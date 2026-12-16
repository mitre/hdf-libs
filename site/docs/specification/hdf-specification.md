# Heimdall Data Format (HDF) v3.9.0 Specification

**Version**: 3.9.0
**Schema**: JSON Schema draft 2020-12
**License**: Apache-2.0 | The MITRE Corporation

## Overview

HDF is a JSON format for representing security assessment data. It normalizes outputs from vulnerability scanners, compliance checkers, and configuration auditors into a unified data model. Seven document types cover the full assessment lifecycle, plus a continuous-monitoring change-event stream (section 8).

| Document | Purpose | Key Fields |
|----------|---------|------------|
| **Results** | Assessment findings (pass/fail) | baselines, components, statistics |
| **Baseline** | Requirements sets (without findings attached) | requirements, groups, inputs |
| **System** | Description of system under assessment | components, dataFlows, controlDesignations |
| **Plan** | Assessment plan | assessments, schedule |
| **Amendments** | Status overrides (waivers, POAMs) | overrides |
| **Comparison** | Diff between assessments | requirementDiffs, summary |
| **Evidence Package** | Audit bundle | contents (references to other docs) |

Documents reference each other via URI strings: `systemRef`, `planRef`.

## Conventions

- All documents use `"unevaluatedProperties": false` — unknown fields are rejected.
- Date/time values use ISO 8601 (`2026-01-15T10:30:00Z`).
- UUIDs use the RFC 9562 format (which obsoletes RFC 4122); any version is accepted.
- Checksums use `{algorithm, value}` pairs. Algorithms: `sha256`, `sha384`, `sha512`, `blake3`.
- `generator` (optional on all documents): `{name, version}` of the producing tool.
- `labels` (optional on most documents): `{key: value}` string map for flexible grouping. Well-known keys: `system`, `component`, `environment`, `region`, `team`.

### Prose fields

Every HDF prose field — `descriptions[].data`, `Requirement_Core.title` and `.code`, result `message` and `codeDesc`, override `reason`, and every `description`, `justification`, `explanation` and `summary` — is a plain JSON string. Line breaks are `\n` inside that string. There is no array-of-lines form, and none will be added.

**Prose is carried verbatim.** Interior blank lines, CRLF, tabs, leading and trailing whitespace, and a trailing newline are all data. Nothing in HDF normalizes prose on ingest: a converter carries the source tool's text through unchanged, so prose survives a read-write round trip byte-for-byte. HDF normalizes *structure*, not words.

The promise is possible because HDF is JSON. XML (XML 1.0 §2.11) and YAML (YAML 1.2.2 §5.4) both require a parser to fold line breaks to LF, so no format in those families can make it; JSON mandates no line-ending normalization at all, so `"a\r\nb"` and `"a\nb"` are distinct strings that both round-trip unchanged. It is worth stating because edge whitespace is frequently the tool's own output framing — a real InSpec result `message` begins and ends with a newline — and because each exporter would otherwise invent its own trim rule. SARIF 2.1.0 §3.3.2 is the precedent for saying it out loud: a producer "SHALL preserve the text artifact's line breaking convention (for example, `\n` or `\r\n`)".

**HDF declares no markup.** Not per field, not per document; no markup or format property will be added. A prose value is whatever the source tool emitted. Real converter output in this repository carries plain text (InSpec, STIG), CommonMark (`cyclonedx`, `neuvector`, `snyk`, `sarif`) and raw HTML (`msft-secure-score`, `aws-config`, `netsparker`) in the same fields, and a merged multi-scanner document can hold all three inside one `descriptions[]` array. A consumer that renders HDF prose must therefore sanitize it and must not assume plain text; no HDF library renders prose itself.

**Single-line labels versus prose.** Short single-line labels are exactly `descriptions[].label` (declared at five schema sites: `Requirement_Core.descriptions[]`, `Requirement_Description`, `Evaluated_Requirement.descriptions[]`, and both `Baseline_Requirement_Descriptions` declarations), `Milestone.title`, `Source.label`, `Per_Source_Summary.label`, `Annotation.label`, and `Scanner_Conflict.values[].sourceLabel`. Everything else listed above is prose and carries no length, line-break or whitespace constraint. `Requirement_Core.title` is prose despite its name: it is a pass-through of a foreign tool's free-text field (InSpec control titles, XCCDF element text, Graph API titles), and real emitted values contain line breaks and trailing spaces. `Baseline_Metadata.title` and `Requirement_Group.title` are prose for the same reason. `Milestone.title` is the only field that currently carries a single-line pattern (`minLength: 1` plus a pattern banning line breaks and edge whitespace), and that pattern is the precedent shape for any future label constraint.

**Where normalization is legitimate.** Only at an export boundary whose own type forbids what HDF allows, and only for that target. `dev-docs/adr-0014-oscal-namespace-and-prose-carriage.md` §1.7.1 collapses line terminators and trims edge whitespace for OSCAL `StringDatatype` sinks, carrying the exact HDF value in the accompanying `remarks`; that rule is scoped to those sinks and is not generalized. An OSCAL `markup-multiline` home must pass `\n` through untouched, because a blank line is the paragraph delimiter there. A target that folds line endings by specification (XCCDF, or any other XML sink) returns LF-normalized prose — the target format's documented loss, stated per exporter, not an HDF rule.

### Requirement identity

A requirement id names **the requirement**, not one finding of it: `SV-238196` is "is this control satisfied?", `CVE-2024-3094` is "is this vulnerability present?". Several entries in one baseline may carry the same id, and that is legal and ordinary: one scanner reporting one CVE against several packages emits one entry per package, and an overlay profile restates the requirements it inherits. An id is therefore not an instance key. Readers index requirements as id to list, never id to one; an amendment addressing an id applies to every entry carrying it; and a comparison counts an id once however many entries carry it. Converters in this repository roll the instances of one id in one baseline into a single requirement with one result per instance, but a consumer must still expect documents from other producers, and older ones from this one, to repeat an id.

### Component identity

A `componentId` names one asset across documents: the system's component, every scan of it, the plan that assesses it and the amendments scoped to it. Any RFC 9562 UUID is valid, and a producer may assign ids however it likes; the hdf CLI never replaces an id a component already has.

The HDF libraries derive one, when asked, as `v5(seed, identity key)`. The identity key is `<type>:<field>=<value>`, fields joined by `&`, built from the component's type-specific fields after normalization. The seed is the first of the following that was given:

1. the system UUID (`--system-id`), recorded as `externalIds.systemUUID`;
2. an issuer's namespace, `v5(DNS namespace, host)` for the issuing system's host (`--uuid-issuer`), recorded as `externalIds.uuidIssuer`;
3. the HDF default namespace `d2bc4859-08fe-56ed-8e64-ab29ead9f28f`, which is `v5(URL namespace, "https://mitre.github.io/hdf-libs/hdf-cli")`, used only when ids are asked for with no seed (`--generate-component-id`).

Where one `--component-id` is given for an output with several components, it is the seed instead, so it salts each component's id. With none of these options, no id is derived.

The same asset therefore gets the same id in every document made with the same seed. The rules per type and the normalization are in [Component identity](../packages/hdf-cli.md#component-identity). The expected ids are in `hdf-utilities/testdata/identity-cases.json`, which the Go and TypeScript implementations both test against.

**A derived id discloses its inputs.** A v5 UUID is a SHA-1 hash of the seed and the key, not a secret. Anyone who knows the seed can test a guess at a component's identity fields, such as a host name, against its `componentId`. The default namespace and every issuer namespace are public. A `componentId` must not be relied on to hide which asset it names; use random v4 ids where ids must not be linkable. Under an issuer seed, an asset in two systems of one issuer gets one id in both, by design.

### Evidence data encoding

`Evidence` carries supporting material on a requirement or override; its `data` field is required and must be non-empty (`minLength: 1`). The `encoding` field names how to read `data` — `utf-8` for the raw text of a `code`/`log` entry, the URL string for a `url` entry, or `base64` for a `screenshot`/`file`. When `encoding` is exactly `base64` (lowercase), `data` must be **bare base64** matching OSCAL's `Base64Datatype` (`^[0-9A-Za-z+/]+={0,2}$`): no `data:` URI prefix, no surrounding URL, and no line breaks. A file or screenshot is therefore the raw base64 of its bytes; a link to an external artifact is a `url` entry, not a `base64` body. *(data non-emptiness and the bare-base64 rule tightened in v3.7.0)*

### Cardinality invariants

Several arrays in the schema declare `minItems: 1`:

| Path | Constraint |
|------|------------|
| `Evaluated_Baseline.requirements` | minItems: 1 |
| `Evaluated_Requirement.results` | minItems: 1 |
| `Evaluated_Requirement.descriptions` | minItems: 1 (must include label `default`) |
| `Baseline.requirements` | minItems: 1 |
| `Baseline_Requirement.descriptions` | minItems: 1 (must include label `default`) |
| `Components` (system) | minItems: 1 |

**Rationale.** An HDF Results document records the outcome of an assessment. A baseline with zero requirements (or a requirement with zero results) is structurally meaningless — it implies the producer claims an assessment happened but recorded no work. The cardinality invariants force producers to commit to a non-empty record, and let consumers (Heimdall app, `hdf query`, dashboards, downstream OSCAL exporters) safely access `requirements[0].results[0]` and `requirements[0].descriptions[0]` without defensive null-checking. `baselines` itself carries no `minItems`: a results document may hold zero baselines, and a consumer indexing `baselines[0]` must check first. Empty arrays would also be semantically ambiguous: clean scan? filter excluded everything? truncated input? converter bug? An explicit record disambiguates. The constraint matches peer formats — OSCAL `AssessmentResult` and InSpec profiles have equivalent non-empty-collection guarantees.

**Migration note.** Legacy HDF (the InSpec-ExecJSON-shaped output that the original Heimdall2 mappers produced) did **not** enforce these cardinality invariants. A clean Heimdall2 scan emitted `profiles[0].controls: []` and the consumer was expected to tolerate empty arrays. The v3 schema deliberately tightened the contract: producers MUST emit non-empty arrays, and MUST synthesize per the conventions below — a `passed` placeholder for a clean scan, a `notReviewed` result for a requirement the source carried without one. Consumers reading v3 HDF can rely on first-element access being safe; producers translating from legacy HDF v2 (InSpec-shaped) data MUST add synthesis at the converter boundary.

### Clean-scan convention: synthesize a `passed` placeholder

A direct consequence of the cardinality invariants: a scanner that runs cleanly (zero findings) still must produce at least one requirement and one result. Converters MUST synthesize a placeholder rather than emitting an empty array.

**Shape:**

| Field | Value |
|-------|-------|
| `id` | `<source>-no-findings` (kebab-case converter source name) — or `<sub-tool>-no-findings` for multi-baseline converters where each baseline represents a distinct sub-tool (e.g. SARIF per-run, MSDO per-scanner) |
| `title` | `"No findings reported"` |
| `impact` | `0` |
| `tags` | `{}` |
| `descriptions[0]` | `{label: "default", data: <codeDesc>}` |
| `results[0].status` | `passed` |
| `results[0].codeDesc` | `<Tool> <verb> <target> and reported zero <noun>.` (verb: `scanned` default, `analyzed` for SCA tools, `ran` for multi-tool wrappers; noun: `findings` default, `vulnerable components` for SCA/dependency/container-vuln tools) |
| `results[0].startTime` | scan timestamp from source, or current time if unavailable |

**Spec-backed semantics for `passed`.** This is not a "no information" placeholder — it is a positive assertion that the scan ran against in-scope inputs and detected nothing wrong. The framing aligns with: NIST SP 800-53A *Satisfied*, OSCAL `satisfied`, XCCDF `pass`, STIG *Not_a_Finding*, and SARIF v2.1.0 §3.14.23, the `results` property, which states that "if the tool did not detect any results, `results` **SHALL** be an empty array". That section is also where SARIF parts company with its own generic array rule: §3.7.2 defaults an absent array-valued property to an empty array "unless the property's description specifies otherwise", and §3.14.23 specifies otherwise — an absent `results` defaults to **null**, meaning the tool did not analyse, which is a different claim from finding nothing.

**Distinguish from `notApplicable`.** Synthesize `notApplicable` (not `passed`) when the rule's applicability check itself didn't fire — e.g. a cloud-config rule with zero in-scope resources, where the rule never evaluated against anything. The two convey materially different audit positions: `passed` says "we checked and you're compliant"; `notApplicable` says "we didn't check this one." Producers SHOULD use whichever the source format's semantics support; consumers SHOULD treat them as distinct. A third position — the source carried the requirement but recorded no result for it — is neither of these; see the convention below.

Reference helper implementations: `shared.BuildNoFindingsRequirement` (Go) and `buildNoFindingsRequirement` (TypeScript) in `hdf-converters/shared/`. Every in-tree converter that emits a `passed` placeholder for clean scans calls one of these.

### Resultless-requirement convention: synthesize a `notReviewed` result

Distinct from the clean-scan case above, which concerns a whole scan that found nothing. Here the scan ran and reported findings, but one requirement carries no result of its own. Converters MUST synthesize a result rather than emitting an empty array, and that result SHOULD be `notReviewed`.

**Shape:**

| Field | Value |
|-------|-------|
| `results[0].status` | `notReviewed` |
| `results[0].codeDesc` | `Synthesized because <reason>`, with no closing period — the reason names what the source did not carry, in that format's own vocabulary |
| `results[0].startTime` | the same scan timestamp the requirement's real results would carry; the zero time when the source supplies none |

**Why not `passed`.** `passed` is a positive assertion that the scan checked this requirement and found it compliant. A source that recorded no result made no such claim, and a converter cannot manufacture one: a report-only-failures tool omits what it did not flag, but it equally omits what it never ran, and the two are indistinguishable from the output alone. `notReviewed` says only what is true — the requirement is present and nothing was established about it. It also lands in the compliance denominator rather than the numerator (see `../architecture/status-determination.md`), so the gap lowers the score instead of silently inflating it.

**Why not `notApplicable`.** That asserts the requirement was out of scope, which is a claim about applicability the source did not make either. An explicit scope declaration — an InSpec `impact 0.0`, a suppression, a waiver — is what justifies `notApplicable`; the absence of a result is not.

In-tree cases, each reachable only from a source shape no published sample carries: a Fortify FVDL `<Description>` whose classID matches no `<Vulnerability>` (rule-catalog metadata with no finding behind it), an OWASP ZAP alert carrying no `instances[]` (an alert with nothing locating it), and an InSpec control with no `results` key. Reference helpers: `shared.SynthesizedNoResultsResult` (Go) and `synthesizedNoResultsResult` (TypeScript); both take the reason, because what the source failed to carry differs per format and the `codeDesc` must say which.

**Ordering constraint for overlay sources.** Where a converter flattens an overlay or wrapper chain, synthesize **after** the flatten, not per source requirement. Flattening decides which layer's results win by taking whichever side is non-empty, so filling earlier makes every layer appear non-empty and the real results lose to a synthesized placeholder.

### Default-description convention

`descriptions` carries `contains: {label: "default"}` in addition to `minItems: 1`, so a non-empty array is not sufficient on its own — one entry MUST be labeled `default`. Where a source carries other labeled prose but no default (an OWASP ZAP alert with a `solution` and no `desc`; a GitLab vulnerability with remediation and no `description`), converters prepend `{label: "default", data: ""}`, placed first per the convention above.

The data stays empty deliberately. Relabeling the source's own prose, or copying the requirement's title into it, would assert that the source described the requirement when it did not — and the title is already carried in `title`.

---

## 1. Results

Assessment findings from running security checks against target systems.

**Schema ID**: `https://mitre.github.io/hdf-libs/schemas/hdf-results/v3.9.0`

### Top-Level Fields

A Results document is the primary output of HDF converters. It captures what was scanned (components), what was checked (baselines with requirements), and what happened (results with pass/fail status). The `tool` field identifies the original security tool; `generator` identifies the converter that produced the HDF file. Cross-document links (`systemRef`, `planRef`) connect results to the broader assessment context.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| baselines | Evaluated_Baseline[] | **yes** | Baselines evaluated with findings |
| components | Component[] | no | System components assessed |
| statistics | Statistics | no | Duration, result counts |
| timestamp | date-time | no | When assessment ran |
| tool | Tool | no | Security tool that produced scan data (`{name, version, format}`) |
| generator | Generator | no | Tool that produced this HDF file |
| runner | Runner | no | Execution environment (distinct from components) |
| integrity | Integrity | no | Cryptographic integrity metadata |
| preAmendmentChecksum | Checksum | no | Hash of this document as it stood immediately before the most recent amendment application, written by `hdf amend apply`. Covers the results file's raw bytes as read, not a canonical form. Records only the most recent step: re-applying replaces it rather than accumulating. Distinct from the override-level `previousChecksum`, which chains amendments to each other over a canonical form *(v3.6.0)* |
| systemRef | URI-reference | no | Link to System document |
| planRef | URI-reference | no | Link to Plan document |
| extensions | object | no | Closed carrier: `passthrough` (tool-specific metadata) and `rawSourceArtifacts` (see Raw_Source_Artifact). Closed and typed from v3.8.0; previously an open tool-specific object *(v3.8.0)* |
| id | UUID | no | Unique assessment run identifier |
| remediation | Remediation | no | Reference to automated fix resources |
| externalReferences | External_Reference[] | no | Inert references to external artifacts (CTI/STIX, BOMs, advisories, runbooks) relevant to the assessment as a whole *(v3.5.0)* |
| derivation | Derivation | no | Lineage of a reconciled result set reassembled from a seed snapshot plus change events (see Section 8); absent on documents produced directly by a scan *(v3.5.0)* |

### Evaluated_Baseline

An evaluated baseline represents the results of a set of security tests that have been run against a target system, aligned back to a baseline. It contains the original baseline metadata (name, version, author information) plus the assessed requirements with their pass/fail results. For example, an Evaluated Baseline could represent a Security Content Automation Protocol (SCAP) benchmark after it is evaluated. In InSpec terms, an Evaluated Baseline is a profile after it has been executed against a target with `inspec exec` and produced results. HDF converters should produce one evaluated baseline per scan profile, scanner module, or logical grouping of checks in the source tool's output.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | **yes** | Unique baseline name |
| requirements | Evaluated_Requirement[] | **yes** | Assessment findings; minItems: 1 |
| title | string | no | Human-readable title |
| version | string | no | Baseline version |
| description | string | no | Detailed description |
| maintainer | string | no | Maintainer name/contact |
| summary | string | no | e.g. STIG header |
| copyright | string | no | Copyright holder(s) |
| copyrightEmail | string | no | Copyright contact email |
| license | string | no | e.g. "Apache-2.0" |
| status | string | no | e.g. "loaded" |
| statusMessage | string | no | Explanation of status |
| groups | RequirementGroup[] | no | Logical groupings of requirements |
| inputs | Input[] | no | Typed parameters for execution |
| depends | Dependency[] | no | Baseline dependencies |
| supports | SupportedPlatform[] | no | Supported platform targets |
| integrity | Integrity | no | Cryptographic integrity metadata for this baseline |
| originalChecksum | Checksum | no | Immutable baseline definition hash |
| resultsChecksum | Checksum | no | Raw results hash (before amendments) |
| parentBaseline | string | no | Parent baseline name (overlay/wrapper) |
| labels | {string: string} | no | Key-value grouping metadata |
| externalReferences | External_Reference[] | no | Inert references to external artifacts relevant to the baseline definition (CTI/STIX, advisories, source catalogs) *(v3.5.0)* |
| extensions | object | no | Closed carrier: `passthrough` (tool-specific metadata) and `rawSourceArtifacts` (see Raw_Source_Artifact). Closed and typed from v3.8.0; previously an open tool-specific object *(v3.8.0)* |

### Evaluated_Requirement

A single security requirement with test results. Each requirement maps to one testable security control — an InSpec control, a SonarQube rule, a Nessus plugin, or an OSCAL control objective. The `impact` score (0.0–1.0) indicates severity, `tags` carry framework mappings (NIST SP 800-53, CCI, CWE), and `results` holds the individual test executions. Multiple results occur when the same check runs against multiple resources or when findings are grouped by rule.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| id | string | **yes** | Requirement identifier, e.g. "SV-238196" |
| impact | number | **yes** | Severity score 0.0–1.0 |
| tags | {string: any} | **yes** | Metadata; common keys: `nist`, `cci`, `severity`, `cwe` |
| results | RequirementResult[] | **yes** | Test executions; minItems: 1 |
| descriptions | Description[] | **yes** | Must include label "default"; minItems: 1 |
| title | string | no | Human-readable title |
| code | string | no | Source code of the check |
| severity | Severity | no | Explicit severity rating |
| effectiveStatus | ResultStatus | no | Status after applying overrides |
| sourceLocation | SourceLocation | no | File path and line number |
| refs | Reference[] | no | External document references |
| statusOverrides | StatusOverride[] | no | Audit trail of status changes |
| poams | PoamElement[] | no | Remediation tracking (don't change status) |
| evidence | Evidence[] | no | Screenshots, logs, code samples |
| disposition | OverrideType | no | Override disposition applied to this requirement |
| effectiveImpact | number | no | Effective impact after overrides (0.0–1.0) |
| effectiveChecksum | Checksum | no | sha256 over the resolved effective posture (`{status, impact, disposition}`) for per-control change detection; flips only when the operative posture changes *(v3.5.0)* |
| controlType | ControlType | no | NIST SP 800-53 / SP 800-53A categorization: `policy` \| `procedure` \| `technical` \| `management` \| `operational` *(v3.2.0)* |
| verificationMethod | VerificationMethod | no | How this requirement is verified: `automated` \| `manual-by-design` \| `manual-pending-automation` \| `hybrid`. Disambiguates the two cases that null `code` previously overloaded *(v3.2.0)* |
| applicability | Applicability | no | Within-baseline applicability: `required` \| `optional` \| `advisory`. Distinct from severity (risk weight) and status (lifecycle) *(v3.2.0)* |
| cvss | CVSS[] | no | Typed CVSS scoring for the finding. Multi-entry to handle multi-CVE findings; all four major CVSS versions supported *(v3.3.0)* |
| epss | EPSS | no | EPSS exploit-probability data (percentile + score) *(v3.3.0)* |
| kev | Kev | no | CISA Known Exploited Vulnerabilities catalog status *(v3.3.0)* |
| cwe | string[] | no | CWE classification IDs (e.g. `CWE-79`). Replaces free-form `tags.cwe` *(v3.3.0)* |
| affectedPackages | Affected_Package[] | no | Affected-package identifiers (ecosystem + name + version) for vulnerability findings *(v3.3.0)* |
| externalReferences | External_Reference[] | no | Inert references to external artifacts relevant to this requirement (CTI/STIX correlation, advisories, control/definition sources) *(v3.5.0)* |

### RequirementResult

A single test execution within a requirement. Each result records what was tested (`codeDesc`), when (`startTime`), how long it took (`runTime`), and the outcome (`status`). For failed tests, `message` explains the failure. For errors, `exception` and `backtrace` capture the fault. The `resource` and `resourceId` fields identify the specific system resource that was tested (e.g. a file, service, or package).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| status | ResultStatus | **yes** | Test outcome |
| codeDesc | string | **yes** | Description of what was tested |
| startTime | date-time | **yes** | When test started |
| runTime | number | no | Execution time in seconds |
| message | string | no | Explanation of result |
| exception | string | no | Exception type if error occurred |
| resource | string | no | Resource type tested, e.g. "file", "service" |
| resourceId | string | no | Resource identifier, e.g. "/etc/passwd" |
| backtrace | string[] | no | Stack trace if exception occurred |
| rawSourceRecord | Raw_Source_Record | no | The source tool's own record for this result, carrying every field the record had. Complete, not necessarily byte-exact (see Raw_Source_Record) *(v3.8.0)* |

### Raw_Source_Record *(v3.8.0)*

The source tool's own record for one result: the one entry in the converter's input that produced it. It is scoped to the result deliberately. For a vulnerability scanner the native record is one (vulnerability, package) pair, which is exactly one result, so a CVE reported against two packages yields two records that differ only in the package they matched; held on the requirement, those two would collide. It is distinct from `extensions.rawSourceArtifacts[]`, which carries whole input artifacts (`pointer` ties a record to its place in one), and from `code`, which is the code that ran to evaluate the requirement.

The definition is closed: three required members and an optional `pointer`, and no other key. Producer data HDF does not model belongs in `extensions.passthrough`.

**Complete, not necessarily byte-exact.** `content` carries every field and value the source record had. A producer should write the record's bytes unchanged where it can. One that cannot, notably a converter implemented in two languages whose JSON serializers disagree on key order, HTML escaping and number rendering and which must therefore canonicalize to stay byte-identical with its twin, may write a canonically serialized form instead. That form keeps every field and value but not the original key order, insignificant whitespace or duplicate keys. A consumer must therefore compare records by parsing them, not by comparing bytes, and must not expect a checksum of `content` to match a checksum of the input. Carriage that is byte-exact is `extensions.rawSourceArtifacts[]` (see Raw_Source_Artifact).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| content | string | **yes** | The source record, complete but not necessarily byte-exact (see above) |
| encoding | ExternalReferenceEncoding | **yes** | How to read `content`: `utf-8` for text, `base64` for bytes that are not valid UTF-8 text |
| mediaType | string | **yes** | IANA media type of this record, which for a fragment of a larger artifact may be narrower than the artifact's own, e.g. `application/json` for one match object out of a JSON report |
| pointer | string | no | Where the record sits inside the artifact it came from: a JSON Pointer (RFC 6901) for JSON sources, an XPath for XML ones, e.g. `/matches/3`. Omitted when the source's shape gives a record no addressable location |

### Raw_Source_Artifact *(v3.8.0)*

One artifact exactly as a converter received it, before conversion, carried in `extensions.rawSourceArtifacts[]`. That member is an array because a conversion can consume more than one artifact (the OSCAL profile path takes a profile and a catalog); every other converter takes one input. It pairs with Raw_Source_Record, the per-result record, which points back into one of these artifacts.

It is an External_Reference used for a single purpose, so the same primitive both points and embeds, with two differences the schema enforces: `document` is forbidden, and an entry that embeds must carry `mediaType` as well as `encoding`. An entry that only points at a location may omit `mediaType`, `content` and `encoding`.

**Bytes, not a parsed copy.** `document` holds a parsed JSON object, so embedding through it would discard the original whitespace, key order, duplicate keys and trailing bytes, which leaves the artifact unreconstructable and its checksum unverifiable against what is stored. A JSON input therefore carries as a `content` string like every other input.

Populating it is required of ingest converters by policy, enforced by the converter contract and test harness rather than by a schema `required`: a tool that emits HDF natively has no source artifact, and requiring the field would make valid native HDF invalid.

**Relationship to `passthrough`.** `extensions` is closed to these two members. `passthrough` is the permissive catch-all for producer data HDF does not model, and HDF neither reads nor interprets it. It is not where the pre-converted source artifact goes: v2 put it there only because nothing else had room, and `rawSourceArtifacts` gives the bytes a checksum, a media type and a reference contract that an untyped object cannot.

**Relationship to `rawSourceRecord`.** This carries whole input artifacts; a Raw_Source_Record carries the one record inside one of them that produced a single result, and its `pointer` ties the two together. This is the byte-exact carriage, where a `rawSourceRecord` is complete but not necessarily byte-exact. A consumer that wants the whole input reads the artifact; one that wants provenance for a single finding reads the record.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| sourceName | string | **yes** | The tool that produced the artifact |
| externalId | string | no | Identifier of the artifact within `sourceName`, as on External_Reference |
| href | string | no | Location of the artifact, only when the caller supplied one that means something to a reader, never a producer's local filesystem path |
| description | string | no | Human-readable description, as on External_Reference |
| rel | string | no | `raw-source` |
| kind | string | no | Open category token, as on External_Reference |
| mediaType | string | no | Media type of the bytes. Required whenever `content` is present. Derived from the converter's declared input family (json → `application/json`, xml → `application/xml`, text → `text/plain`) and overridden by converters that know their bytes more precisely (CSV, NDJSON, JavaScript-wrapped JSON) |
| checksum | Checksum | no | Hash of the exact bytes the converter read |
| addedBy | Identity | no | Who attached the reference, as on External_Reference |
| addedAt | date-time | no | When the reference was attached, as on External_Reference |
| content | string | no | The artifact's bytes exactly as the converter received them; a JSON input too, as a string |
| encoding | ExternalReferenceEncoding | no | How to read `content`: `utf-8` for text, `base64` for anything that is not valid UTF-8 text. Required whenever `content` is present, and not allowed without it |

### Component

The system element that was assessed. Components are polymorphic — each has a `type` discriminator that determines which additional fields are available. All components share `name`, `type`, and optional fields for identity (`componentId`), ownership (`owner`), external cross-references (`externalIds`), labels, BOM attachment (`boms[]` — SBOM, AI-model, or dataset), artifact integrity (`integrity[]`), baseline references, per-system input overrides, and a target selector. Components in Results are typically populated with minimal fields by converters; components in System documents carry the full set including `componentId` for cross-document correlation.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | **yes** | Human-readable component name |
| type | ComponentType | **yes** | Discriminator (see types below) |
| componentId | UUID | no | Stable identity for cross-document correlation |
| description | string | no | Component role or purpose |
| owner | Identity | no | Team or individual responsible for this component |
| externalIds | {string: string} | no | External ID map (aws, azure, cmdb, emass) |
| labels | {string: string} | no | Key-value grouping metadata |
| boms | BillOfMaterials[] | no | Component-scoped BOMs (SBOM, `ai-model`, `dataset`, or reserved `bomType`), by passthrough or normalized. Replaces the former `sbom`/`sbomRef`/`sbomFormat` trio *(v3.4.0)* |
| integrity | Checksum[] | no | Cryptographic integrity of the component's artifact (model weights/shards, dataset archive, image, package bytes). Generic home replacing per-type `digest`/`checksum` *(v3.4.0)* |
| baselineRefs | string[] | no | Names of baselines that apply |
| inputOverrides | InputOverride[] | no | System-specific overrides for baseline input values |
| targetSelector | TargetSelector | no | Label selector matching targets that belong to this component |

**Type-specific fields:**

| Type | Extra Fields |
|------|-------------|
| host | hostname, fqdn, domain, ipAddress, macAddress, osName, osVersion |
| containerImage | imageId, registry, repository, tag |
| containerInstance | containerId, image, runtime |
| containerPlatform | platformType, clusterName, namespace, version |
| cloudAccount | provider, accountId, region |
| cloudResource | provider, resourceType, resourceId, arn, region |
| repository | url, branch, commit |
| application | url, version, environment |
| artifact | packageManager, packageName, version |
| network | cidr, gateway |
| database | engine, version, host, port |
| aiModel *(v3.4.0)* | modelId, version (detail in the attached `ai-model` BOM) |
| dataset *(v3.4.0)* | datasetId, version (detail in the attached `dataset` BOM) |

---

## 2. Baseline

Security requirements without results (before assessment).

**Schema ID**: `https://mitre.github.io/hdf-libs/schemas/hdf-baseline/v3.9.0`

Shares the baseline metadata fields with Evaluated_Baseline but uses `Baseline_Requirement` (no results, no effectiveStatus) instead of `Evaluated_Requirement`. The evaluation-only fields of Evaluated_Baseline (`statusMessage`, `parentBaseline`, `originalChecksum`, `resultsChecksum`, `extensions`) are not defined on a Baseline document.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | **yes** | Unique baseline name |
| requirements | Baseline_Requirement[] | **yes** | Security requirements; minItems: 1 |
| groups | RequirementGroup[] | no | Logical groupings of requirements |
| inputs | Input[] | no | Typed parameters for execution |
| depends | Dependency[] | no | Baseline dependencies |
| integrity | Integrity | no | Cryptographic integrity metadata for this baseline |
| remediation | Remediation | no | Reference to automated fix resources |
| generator | Generator | no | Tool that produced this file |
| title | string | no | Human-readable title |
| description | string | no | Prose description, more detailed than summary |
| version | string | no | Baseline version |
| maintainer | string | no | Maintainer name/contact |
| summary | string | no | e.g. STIG header |
| copyright | string | no | Copyright holder(s) |
| copyrightEmail | string | no | Copyright contact email |
| license | string | no | e.g. "Apache-2.0" |
| status | string | no | e.g. "loaded" |
| supports | SupportedPlatform[] | no | Supported platform targets |
| labels | {string: string} | no | Key-value grouping metadata |
| externalReferences | External_Reference[] | no | Inert references to external artifacts relevant to the baseline definition (CTI/STIX, advisories, source catalogs) *(v3.5.0)* |

### Baseline_Requirement

A security requirement before assessment. Shares `Requirement_Core` with Evaluated_Requirement but carries none of the evaluation-side fields: no results, effectiveStatus, effectiveImpact, effectiveChecksum, disposition, statusOverrides, poams, or evidence, and none of the vulnerability-finding fields (`cvss`, `epss`, `kev`, `cwe`, `affectedPackages`), which exist only on Evaluated_Requirement. Used to represent standalone baselines (STIG profiles, CIS benchmarks) and in OSCAL catalog/profile conversions where no assessment has occurred yet.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| id | string | **yes** | Requirement identifier |
| impact | number | **yes** | Severity score 0.0–1.0 |
| tags | {string: any} | **yes** | Metadata; common keys: `nist`, `cci`, `severity` |
| descriptions | Description[] | **yes** | Must include label "default"; minItems: 1 |
| title | string | no | Human-readable title |
| code | string | no | Source code of the check |
| severity | Severity | no | Explicit severity rating |
| sourceLocation | SourceLocation | no | File path and line number |
| refs | Reference[] | no | External document references |
| controlType | ControlType | no | NIST SP 800-53 / SP 800-53A categorization: `policy` \| `procedure` \| `technical` \| `management` \| `operational` *(v3.2.0)* |
| verificationMethod | VerificationMethod | no | How this requirement is verified: `automated` \| `manual-by-design` \| `manual-pending-automation` \| `hybrid` *(v3.2.0)* |
| applicability | Applicability | no | Within-baseline applicability: `required` \| `optional` \| `advisory` *(v3.2.0)* |
| externalReferences | External_Reference[] | no | Inert references to external artifacts relevant to this requirement (CTI/STIX correlation, advisories, control/definition sources) *(v3.5.0)* |

---

## 3. System

Describes a system under assessment. A system document defines the authorization boundary, including what components make up the system, its security categorization (FIPS 199), and its authorization status (ATO). This corresponds to a FedRAMP system or an OSCAL SSP's system characteristics. Results and amendments reference the system via `systemRef` to establish which system the assessment applies to.

**Schema ID**: `https://mitre.github.io/hdf-libs/schemas/hdf-system/v3.9.0`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | **yes** | System name |
| components | Component[] | **yes** | System components |
| systemId | UUID | no | Stable identity for cross-document correlation independent of file location; expected in production documents |
| owner | Identity | no | Team or individual responsible for the system's authorization and compliance (OSCAL `system-owner` responsible-party) |
| identifier | string | no | System identifier (e.g. FedRAMP ID) |
| identifierScheme | string | no | Identifier scheme (e.g. "fedramp") |
| description | string | no | System description |
| authorizationStatus | AuthorizationStatus | no | ATO status |
| authorizationDate | date | no | Date of authorization decision |
| categorizationLevel | CategorizationLevel | no | FIPS 199 categorization |
| boundaryDescription | string | no | System boundary narrative |
| controlDesignations | ControlDesignation[] | no | Control inheritance declarations |
| dataFlows | DataFlow[] | no | Data flows between components or external endpoints |
| boms | BillOfMaterials[] | no | System-scoped BOMs whose subject is the authorization boundary rather than one component (e.g. a SaaSBOM of services, a KBOM of cluster inventory, an OBOM); component-scoped BOMs attach on the component *(v3.4.0)* |
| labels | {string: string} | no | Key-value grouping metadata |
| integrity | Integrity | no | Cryptographic integrity metadata for this document |
| version | string | no | Document version |
| createdAt | date-time | no | When this document was created (RFC 3339) *(v3.9.0)* |
| generator | Generator | no | Tool that produced this file |
| externalReferences | External_Reference[] | no | Inert references to external artifacts describing the system's threat environment or context (CTI/STIX, BOMs, advisories) *(v3.5.0)* |

### System Component

System components use the same polymorphic Component type as Results (see Section 1). `componentId` is optional, but a data flow endpoint, a control designation or a cross-document reference can only name a component that carries one.

### Data Flow

Describes a data flow between components within the system or to external endpoints. Used for authorization boundary diagrams and data flow documentation. The `to` endpoint is one of: a local `componentId` (UUID), a `Cross_System_Reference` (`{systemRef, componentId}` naming a component in another system document), or an `External_Endpoint` (`{external: true, description}` for an endpoint outside all modeled systems).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| from | UUID | **yes** | Source componentId |
| to | UUID \| CrossSystemReference \| ExternalEndpoint | **yes** | Destination (local component, component in another system, or external endpoint) |
| protocol | string | no | Protocol (e.g. "https", "grpc", "jdbc") |
| port | integer | no | Port number (1–65535) |
| direction | Direction | no | `unidirectional` (from→to only) or `bidirectional` (e.g. request/response) |
| description | string | no | Flow description |
| authentication | string | no | Authentication mechanism for the connection (e.g. "mTLS", "OAuth2", "Kerberos") |

### Control Designation

Declares a control's designation within the system — whether it is common (provided by another component or external system), system-specific (implemented locally), or hybrid (shared responsibility). This maps to NIST SP 800-53 Appendix C control designations and OSCAL SSP by-component provided/inherited semantics. When `providedBy` is set, the control is provided by a local component; when `systemRef` is set, the provider is in another system's authorization boundary. When neither is set, the provider is external with no formal HDF representation (e.g. a cloud provider's physical security).

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| controlId | string | **yes** | Control identifier (e.g. "SC-7", "AC-2 (1)") |
| designation | ControlDesignationType | **yes** | common, system-specific, or hybrid |
| description | string | **yes** | Justification for this designation |
| providedBy | UUID | no | componentId of local provider |
| systemRef | URI-reference | no | Reference to external system document |
| inheritedBy | UUID[] | no | componentIds that inherit (default: all) |

---

## 4. Plan

Assessment plan defining what to assess and how. A plan document describes the scope, methodology, and schedule for an upcoming security assessment. It references the system under test via `systemRef` and lists the individual assessments to be performed. This corresponds to an OSCAL SAP (Security Assessment Plan) or a FedRAMP test plan.

**Schema ID**: `https://mitre.github.io/hdf-libs/schemas/hdf-plan/v3.9.0`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | **yes** | Plan name |
| assessments | Assessment[] | **yes** | Planned assessment activities |
| planId | UUID | no | Stable identity for this plan; expected in production documents |
| type | PlanType | no | Assessment methodology |
| description | string | no | Plan description |
| systemRef | URI-reference | no | Link to System document |
| schedule | Schedule | no | Assessment schedule |
| labels | {string: string} | no | Key-value grouping metadata |
| integrity | Integrity | no | Cryptographic integrity metadata for this document |
| version | string | no | Document version |
| createdAt | date-time | no | When this document was created (RFC 3339) *(v3.9.0)* |
| generator | Generator | no | Tool that produced this file |
| externalReferences | External_Reference[] | no | Inert references to external artifacts relevant to the plan (CTI/STIX, advisories, methodology documents) *(v3.5.0)* |

### Assessment

A single assessment within a plan — defines which baseline to run against which component.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| baselineRef | URI-reference | **yes** | Reference to baseline to evaluate |
| componentRef | UUID | no | componentId of target component (direct binding) |
| targetSelector | TargetSelector | no | Label selector for target matching |
| inputs | object | no | Resolved input values |
| runner | RunnerConfig | no | Runner/scanner configuration |
| description | string | no | Assessment purpose |

---

## 5. Amendments

Status overrides applied after assessment (waivers, attestations, POAMs).

**Schema ID**: `https://mitre.github.io/hdf-libs/schemas/hdf-amendments/v3.9.0`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | **yes** | Amendment set name |
| overrides | Override[] | **yes** | Status overrides |
| amendmentId | UUID | no | Stable identity for this amendments document; distinguishes several amendment documents targeting the same results |
| description | string | no | Description of this amendment set |
| systemRef | URI-reference | no | Link to System document |
| appliedBy | Identity | no | Who applied the overrides |
| approvedBy | Identity | no | Who approved the overrides |
| labels | {string: string} | no | Key-value grouping metadata |
| integrity | Integrity | no | Cryptographic integrity metadata for this document |
| signature | Signature | no | Digital signature |
| version | string | no | Document version |
| generator | Generator | no | Tool that produced this file |

### Override

A deliberate change to an assessed requirement's compliance status. Waivers grant temporary acceptance of a known risk. Attestations assert manual verification of a requirement that cannot be automatically tested. POAMs track planned remediation with milestones. False positives mark findings confirmed as not applicable. Risk adjustments modify severity based on contextual analysis. Operational requirements document accepted deviations due to mission needs. Inherited overrides indicate that a control is provided by another component or system (typically overriding to notApplicable or passed). Each override records who authorized it, why, and when it expires. The `previousChecksum` field chains each override to the one before it, making an override edited in place after the fact detectable by `hdf amend verify`.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| type | OverrideType | **yes** | Override category |
| requirementId | string | **yes** | Requirement id; the override applies to every entry carrying it (see Conventions, Requirement identity) |
| reason | string | **yes** | Free-text auditor-readable rationale for the override |
| appliedBy | Identity | **yes** | Identity of who applied this amendment |
| appliedAt | date-time | **yes** | When this amendment was applied |
| expiresAt | date-time | **yes** | When this amendment expires. No permanent amendments |
| status | ResultStatus | conditional | New effective status. At least one of `status` or `impact` must be set, **except** when `type: operationalRequirement` (which forbids both) or `type: riskAdjustment` (which forbids `status`: it re-rates impact only) |
| impact | Impact_Override | conditional | Override to the requirement's impact score (`{value: 0.0–1.0}`). At least one of `status` or `impact` must be set; forbidden when `type: operationalRequirement` |
| baselineRef | string | no | Name of the baseline containing the requirement; needed when the system has multiple baselines with overlapping IDs |
| componentRef | UUID | no | componentId this amendment is scoped to; omit for system-wide |
| inheritedFrom | UUID | no | componentId of the local control provider; primarily used with `type: inherited` |
| affectedPackages | Affected_Package[] | no | Software packages this amendment is scoped to (purl/cpe/name+version), distinct from componentRef |
| evidence | Evidence[] | no | Supporting evidence (screenshots, logs, URLs, documents) |
| signature | Signature | no | Digital signature for non-repudiation |
| previousChecksum | Checksum | no | Checksum of the prior amendment; detects an in-place edit of any amendment that has a later one chained to it |
| cvss | CVSS | no | Structured CVSS scoring backing this override; on `riskAdjustment`, `impact.value` should be approximately `cvss.computedScore / 10.0` *(v3.3.0)* |
| justification | Justification | no | Structured controlled-vocabulary classification (VEX-aligned; see the Justification enumeration). Complements (does not replace) `reason` *(v3.3.0)* |
| milestones | Milestone[] | no | Remediation milestones (primarily for `poam` type) |
| externalReferences | External_Reference[] | no | Inert references to the external artifacts behind this override (e.g. the STIX bundle/object motivating an E:H riskAdjustment); distinct from `evidence` *(v3.5.0)* |

---

## 6. Comparison

Diff between two or more assessment documents. A comparison captures how compliance posture changed between scans, across environments, or between baseline versions. The `comparisonMode` indicates the type of analysis (temporal drift, fleet comparison, baseline evolution, etc.). Each requirement diff records whether a control is new, absent, fixed, regressed, or unchanged. Comparisons are produced by `hdf diff` and consumed by dashboards to show trend data.

**Schema ID**: `https://mitre.github.io/hdf-libs/schemas/hdf-comparison/v3.9.0`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| formatVersion | string | **yes** | Comparison format version |
| comparisonMode | ComparisonMode | **yes** | Type of comparison |
| sources | Source[] | **yes** | Documents being compared |
| summary | Summary | **yes** | Aggregate diff statistics |
| requirementDiffs | RequirementDiff[] | **yes** | Per-requirement diffs |
| timestamp | date-time | no | When comparison was generated |
| generator | Generator | no | Tool that produced this file |
| matching | MatchingConfig | no | How requirements were matched |
| baselineDiffs | BaselineDiff[] | no | Per-baseline diffs |
| componentDiffs | ComponentDiff[] | no | Per-component diffs |
| packageDiffs | PackageDiff[] | no | Per-package diffs |
| systemRef | URI-reference | no | Link to System document |
| drift | DriftAnalysis | no | Drift analysis metadata |
| annotations | Annotation[] | no | Human/tool annotations on diffs |
| integrity | Integrity | no | Cryptographic integrity metadata |
| extensions | object | no | Closed carrier: `passthrough` (tool-specific metadata) and `rawSourceArtifacts` (see Raw_Source_Artifact). Closed and typed from v3.8.0; previously an open tool-specific object *(v3.8.0)* |
| externalReferences | External_Reference[] | no | Inert references to external artifacts relevant to the comparison (CTI/STIX, advisories) *(v3.5.0)* |

---

## 7. Evidence Package

Bundles references to assessment artifacts for audit and compliance submission. An evidence package collects results, baselines, amendments, system descriptions, and supporting materials (screenshots, logs, SBOMs) into a single auditable unit. This corresponds to a FedRAMP security package or an OSCAL POA&M submission bundle. The `completenessCheck` field validates that all expected artifacts are present.

**Schema ID**: `https://mitre.github.io/hdf-libs/schemas/hdf-evidence-package/v3.9.0`

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| name | string | **yes** | Package name |
| contents | ContentReference[] | **yes** | References to bundled artifacts; minItems: 1 |
| packageId | UUID | no | Stable identity for this package; expected in production ATO submissions |
| description | string | no | Package description |
| systemRef | URI-reference | no | Link to System document |
| planRef | URI-reference | no | Link to the Plan document that drove the assessment; used for completeness verification |
| preparedBy | Identity | no | Who prepared this package |
| preparedAt | date-time | no | When package was prepared |
| externalEvidence | ExternalEvidenceReference[] | no | References to external native-format evidence (log/telemetry corpora) by URI + hash + format, never transcoded into HDF *(v3.4.0)* |
| completenessCheck | CompletenessCheck | no | Validation of package contents |
| signature | Signature | no | Digital signature |
| labels | {string: string} | no | Key-value grouping metadata |
| integrity | Integrity | no | Cryptographic integrity metadata for this document |
| version | string | no | Document version |
| generator | Generator | no | Tool that produced this file |
| externalReferences | External_Reference[] | no | Inert references to external artifacts relevant to the package beyond the document references it already carries *(v3.5.0)* |

### Content Reference

A reference to an HDF document or BOM/manifest document included in the evidence package.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| type | ContentType | **yes** | Document type; `bom` covers any Bill-of-Materials/manifest document, whose specific kind is carried by the referenced document's `bomType` |
| uri | URI-reference | **yes** | Document location |
| checksum | Checksum | no | Document integrity hash |
| description | string | no | Entry description |
| componentRef | UUID | no | componentId this content relates to |

### External Evidence Reference *(v3.4.0)*

A reference to external native-format evidence (a log or telemetry corpus, or another artifact) carried by URI, integrity hash, and a format discriminator. Reference-only: the artifact is never embedded (corpora can be huge) or transcoded (that would be lossy); it stays canonical in its native format and HDF acts as the structured index. Reserved `format` values are open, serialized standards; custom or vendor-specific kinds use an `x-` prefix (e.g. `x-splunk-export`) so they cannot collide with a value later promoted into the reserved set.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| uri | URI-reference | **yes** | Location of the native-format artifact |
| format | ExternalEvidenceFormat | **yes** | Native format discriminator: `ecs` \| `ocsf` \| `cyclonedx` \| `spdx` \| `raw-log`, or an `x-` prefixed custom value |
| checksum | Checksum | no | Integrity hash of the referenced artifact |
| mediaType | string | no | IANA media type of the on-disk serialization (e.g. `application/x-ndjson`), orthogonal to `format` |
| formatVersion | string | no | Producer-declared format version (e.g. ECS `9.4.0`); free text, not validated against a registry |
| description | string | no | Entry description |
| metadata | ExternalEvidenceMetadata | no | Descriptive metadata: `recordCount` (integer), `timeRange` (`{start, end}` date-times), `collector` (string). Does not affect integrity |

---

## 8. Requirement Change Event *(v3.5.0)*

A single continuous-monitoring event describing how one requirement's posture changed between two same-target results scans. Producers (`hdf events derive`) emit an NDJSON stream of these events; a batch replays onto a seed results document to reassemble a reconciled state (`hdf events apply`) or folds into a `systemDrift` comparison (`hdf events fold`). The unit is the *requirement*, keyed by `(systemRef, componentId, requirementId)` with a per-key integer `sequence` as the sole ordering authority. The key is durable but not an instance key (see Conventions, Requirement identity): where several entries carry one id, their postures fold into the one state the key holds — worst status, highest impact, and a checksum over each entry's own `effectiveChecksum` in document order — and `after` carries every one of them, which is what lets a replay reconstruct the document. The [SIEM export guide](../guides/siem-export.md) documents the change-event projections to OCSF and SARIF.

**Schema ID**: `https://mitre.github.io/hdf-libs/schemas/hdf-requirement-change-event/v3.9.0`

Envelope (CloudEvents-grounded dedup + ordering):

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| eventId | UUID | **yes** | UUIDv5 over the fixed namespace + entity key + sequence; dedup identity |
| source | URI | **yes** | Producer URI recorded on every event |
| sequence | integer (≥0) | **yes** | Per-key monotonic order — the sole ordering authority |
| systemRef | string | **yes** | System reference component of the entity key |
| componentId | UUID | **yes** | Component component of the entity key |
| timestamp | date-time | **yes** | Event occurrence (the next document's scan time) |
| priorChecksum | Checksum \| null | **yes** | effectiveChecksum of the prior state; chains events for a key |
| schemaRef | URI | no | Optional schema reference stamped on the event |

Event body:

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| requirementId | string | **yes** | The requirement whose posture changed |
| state | Event_Requirement_State | **yes** | `new` \| `absent` \| `updated` \| `fixed` \| `regressed` |
| before | Effective_Projection \| null | **yes** | Thin prior posture (`effectiveStatus`, `effectiveImpact`); null for `new` |
| after | Evaluated_Requirement[] \| null | **yes** | Every entry the id carries after the change, in document order (`minItems: 1`); null only for a tombstone `absent` event |
| changeReasons | Change_Reason[] | no | Why the posture changed (same vocabulary as the comparison diff) |

### Derivation *(v3.5.0)*

Lineage stamped on a reconciled Results document (one produced by `hdf events apply` rather than by a scanner) so it can never masquerade as primary scan evidence. Records exactly which seed snapshot and event horizon the document represents; conceptually a PROV qualified derivation. Carried as `derivation` on the Results root; documents produced directly by a scan omit it.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| seed | object | **yes** | The seed snapshot: `{uri, checksum}` (URI-reference plus Checksum of the seed document) |
| source | URI-reference | **yes** | Event-stream producer context whose events were applied (matches the events' envelope `source`) |
| throughSequence | integer (≥0) | **yes** | Event watermark: the highest per-key sequence applied. A full-scan document supersedes the reconciled view as of its scan time; between scans, the reconciled document with the highest watermark is current |
| eventsApplied | integer (≥0) | **yes** | Number of change events applied to the seed |
| asOf | date-time | **yes** | Posture-as-of time of the reconciled view (the analog of PROV `generatedAtTime`) |

---

## Enumerations

### ResultStatus
`passed` | `failed` | `notApplicable` | `notReviewed` | `error`

### Severity
`critical` | `high` | `medium` | `low` | `informational`

### Impact Mapping
Impact is a float 0.0 to 1.0. Conventional mapping to severity:

| Impact | Severity |
|--------|----------|
| 0.9 | critical |
| 0.7 | high |
| 0.5 | medium |
| 0.3 | low |
| 0.0 | informational |

Impact is a severity band and nothing else. It does not make a requirement Not Applicable: that is a `Result_Status`, stated in `results[]` or by a governing `statusOverride`. See [status determination](../architecture/status-determination.md).

### OverrideType
`waiver` | `attestation` | `poam` | `inherited` | `falsePositive` | `riskAdjustment` | `operationalRequirement`

### PlanType
`automated` | `manual` | `hybrid`

### ComparisonMode
`temporal` | `baseline` | `fleet` | `multiSource` | `baselineEvolution` | `systemDrift`

### RequirementState (comparison)
`new` | `absent` | `unchanged` | `updated` | `fixed` | `regressed` | `moved` | `split` | `merged`

### AuthorizationStatus
`authorized` | `denied` | `pendingAuthorization` | `conditionallyAuthorized` | `notYetRequested` | `revoked`

### CategorizationLevel
`low` | `moderate` | `high`

### ComponentType
`host` | `containerImage` | `containerInstance` | `containerPlatform` | `cloudAccount` | `cloudResource` | `repository` | `application` | `artifact` | `network` | `database` | `aiModel` | `dataset`

### Direction (data flow)
`unidirectional` | `bidirectional`

### ControlDesignationType
`common` | `system-specific` | `hybrid`

### HashAlgorithm
`sha256` | `sha384` | `sha512` | `blake3`

### Justification (override)
VEX-aligned controlled vocabulary. The first five values are common to OpenVEX, CSAF VEX, and CycloneDX VEX; the remaining six are CycloneDX-specific and describe why the vulnerable code path is unreachable in the deployed configuration. The enum is extended additively across schema versions, so consumers should validate against the schema version the document declares.

`component_not_present` | `vulnerable_code_not_present` | `vulnerable_code_not_in_execute_path` | `vulnerable_code_cannot_be_controlled_by_adversary` | `inline_mitigations_already_exist` | `requires_configuration` | `requires_dependency` | `requires_environment` | `protected_by_compiler` | `protected_at_runtime` | `protected_at_perimeter`

### ContentType (evidence package)
`hdf-system` | `hdf-baseline` | `hdf-plan` | `hdf-results` | `hdf-amendments` | `hdf-comparison` | `bom`

### ExternalEvidenceFormat (evidence package)
`ecs` | `ocsf` | `cyclonedx` | `spdx` | `raw-log` | `x-<custom>`

### BomType
Reserved, CycloneDX-aligned set: `sbom` | `ai-model` | `dataset` | `hbom` | `cbom` | `saasbom` | `obom` | `mbom` | `kbom`, or an `x-` prefixed custom value. `sbom`, `ai-model`, and `dataset` have normalized extensions; the rest are carried by passthrough only.

### ExternalReferenceEncoding *(v3.8.0)*
How an embedded copy's bytes are read back, on External_Reference and Raw_Source_Record: utf-8 for text, base64 for anything that is not valid UTF-8 text.

`utf-8` | `base64`

---

## Shared Primitives

### Checksum
```json
{ "algorithm": "sha256", "value": "abc123..." }
```

### Generator
```json
{ "name": "sarif-to-hdf", "version": "1.0.0" }
```

### Tool
```json
{ "name": "Semgrep", "version": "1.34.0", "format": "SARIF" }
```

### Identity
```json
{ "type": "email", "identifier": "compliance@agency.gov" }
```
Types: `email`, `username`, `system`, `agent`, `simple`, `other`. Use `email` for email addresses, `username` for user accounts, `system` for deterministic non-interactive automation (CI jobs, cron, scanners), `agent` for an AI/LLM agent acting with autonomy (kept distinct from `system` so AI-generated provenance can be audited separately), `simple` for a basic string identifier, or `other` for a custom identity system.

### Description
```json
{ "label": "default", "data": "The system must..." }
```
Labels: `default` (required), `check`, `fix`, `rationale` (conventional). `label` is a short single-line label; `data` is prose carried verbatim with no declared markup — see [Prose fields](#prose-fields).

### RequirementGroup
```json
{ "id": "controls/ssh.rb", "title": "SSH Controls", "requirements": ["SV-1", "SV-2"] }
```

### Dependency
```json
{ "name": "os-baseline", "url": "https://...", "status": "loaded" }
```

### Input
Typed parameters for baseline execution.
```json
{
  "name": "max_sessions",
  "description": "Maximum concurrent sessions",
  "type": "Numeric",
  "value": 10,
  "constraints": { "operator": "le", "limit": 20 }
}
```
Input types: `String` | `Numeric` | `Boolean` | `Array` | `Hash` | `Regexp`.
Comparison operators: `eq` | `ne` | `lt` | `le` | `gt` | `ge` | `contains` | `matches` | `in` | `notIn`.

### SourceLocation
```json
{ "ref": "controls/ssh.rb", "line": 42 }
```

### SupportedPlatform
```json
{ "platformName": "ubuntu", "platformFamily": "debian", "release": "22.04" }
```

### Integrity
Document-level tamper evidence, available on every document root (and on evaluated baselines). `algorithm` and `checksum` are dependent: if one is present the other is required.
```json
{ "algorithm": "sha256", "checksum": "abc123...", "signature": "...", "signedBy": "compliance@agency.gov" }
```

### InputOverride
System-specific override of a baseline input value, carried on a component's `inputOverrides[]`. `inputName` and `value` are required; `baselineRef` scopes the override to one baseline (omit to apply to every baseline defining that input).
```json
{ "baselineRef": "rhel9-stig", "inputName": "max_sessions", "value": 5, "justification": "Kiosk hosts", "approvedBy": { "type": "email", "identifier": "issm@agency.gov" } }
```

### TargetSelector
Label selector matching targets by label key-value pairs; all listed labels must match (AND). Used on components (`targetSelector`) and plan assessments.
```json
{ "labels.component": "WebTier" }
```

### BillOfMaterials *(v3.4.0)*

One extensible `Bom` shape, discriminated by `bomType`, carries any manifest kind either by passthrough (`ref` or `document`, the native manifest untouched) or normalized into a queryable extension. Subject identity (name, version, componentId) is inherited from the host component or system; the BOM never re-owns it. A BOM must carry at least one of `ref`, `document`, `packages`, `model`, or `dataset`, and each normalized extension is permitted only on its matching `bomType`. Attached via `boms[]` on components and on the System root.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| bomType | BomType | **yes** | Manifest kind (see the BomType enumeration) |
| format | string | **yes** | Source manifest format, free-form (e.g. `cyclonedx`, `cyclonedx-ml`, `spdx`, `spdx-ai`, `huggingface`, `croissant`) |
| ref | URI-reference | no | Passthrough by reference to the native manifest document |
| document | object | no | Passthrough by embedding: the native manifest carried opaquely |
| hashes | Checksum[] | no | Integrity of the BOM document itself (not of its subject artifact, which is the component's `integrity[]`) |
| uniqueId | string | no | Stable identifier of the BOM document (CycloneDX `serialNumber`, SPDX `documentNamespace`) |
| license | string \| null | no | License of the BOM document as a whole (SPDX expression) |
| packages | SBOMPackage[] | no | Normalized `sbom` extension: flattened package inventory; each entry `{name (required), version, purl, licenses[]}` |
| model | AIModelExtension | no | Normalized `ai-model` extension: `modelArchitecture`, `parameterCount`, `serializationFormat`, `adaptationType` (`finetune` \| `adapter` \| `quantized` \| `merge`), `baseModelRef`, `datasetRefs[]`, `intendedUse`, `learningApproach`, `task`, `performanceMetrics[]`, `hyperparameters[]`, `inputOutput` |
| dataset | DatasetExtension | no | Normalized `dataset` extension: `recordCount`, `datasetFormat`, `dataClassification`, `intendedUse`, `modality`, `provenance`, `statisticalProperties`, `baseDatasetRefs[]`, `derivation` (`filtered` \| `augmented` \| `merged` \| `sampled`) |

### Reference *(closed v3.8.0)*

The InSpec-inherited reference shape carried in a requirement's `refs[]`. The object is closed from v3.8.0: `ref`, `url` and `uri` are its only members, at least one must be present, and the shipped validators enforce the closure. `External_Reference`, below, is the STIX-aligned type a new converter should reach for; `refs` survives because HDF consumes InSpec output.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| ref | string \| object[] | no | A human-meaningful citation (a book title, as InSpec's `ref 'title'` emits), or an array of reference objects. The array's items are deliberately open, so a source format's own reference record travels verbatim; XCCDF's DPMS target identifiers reach HDF this way |
| url | URI | no | A URL locating the reference |
| uri | URI | no | A synonym of `url`, accepted for documents that spell it that way |

### External_Reference *(v3.5.0)*

A generalized, purpose-agnostic reference to any external artifact by identity and/or location, modeled on the STIX 2.1 `external_references` common property. Cite a CVE, an ATT&CK technique, a STIX bundle/object, a BOM, a runbook, or any vendor artifact. `sourceName` + `externalId` is equivalently a URN (`urn:<sourceName>:<externalId>`), so the by-identity and by-location forms stay interconvertible. A reference is **inert context** — it overrides nothing and carries only lightweight optional attribution. An entry carries `sourceName` and at least one of `externalId`, `href`, `description`, `content` or `document`. It may carry the artifact itself instead of pointing at it: `document` for a JSON object, `content` + `encoding` for anything else. Embedding satisfies the at-least-one rule on its own, so an artifact with no meaningful public location needs no synthetic `href` *(`content` and `document` satisfy the rule from v3.8.0)*. An embedded `document` turns a bare reference into a lossless enrichment envelope (the shape `hdf enrich` writes). Wired onto the results root, `Status_Override`, and other document types.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| sourceName | string | **yes** | The system that names/hosts the artifact (e.g. `cve`, `mitre-attack`, `stix`) |
| externalId | string | no | Identifier within `sourceName` (e.g. `CVE-2021-44228`) |
| href | string | no | URI-reference locating the artifact. Set only when the location is meaningful to a reader, never a producer's local filesystem path |
| description | string | no | Human-readable description |
| rel | string | no | Open relationship token (e.g. `investigate`, `reference`) |
| kind | string | no | Open category token (e.g. `threat-intel`) |
| mediaType | string | no | IANA media type of the artifact, whether retrievable at `href` or embedded in `content` or `document` *(embedded copies from v3.8.0)* |
| checksum | Checksum | no | Integrity hash of the artifact, whether retrievable at `href` or embedded in `content` or `document`; beside embedded bytes it is what makes the copy verifiable *(embedded copies from v3.8.0)* |
| addedBy | Identity | no | Who attached the reference |
| addedAt | date-time | no | When the reference was attached |
| document | object | no | Lossless embedded copy of the referenced artifact as a JSON object (enrichment envelope). An artifact that is not a JSON object embeds through `content` instead |
| content | string | no | Lossless embedded copy of the artifact's bytes, for what `document` cannot hold: XML, CSV, NDJSON, plain text, a JSON array, or bytes that are not valid UTF-8 text. Carried verbatim. Requires `encoding` *(v3.8.0)* |
| encoding | ExternalReferenceEncoding | no | How to read `content` back into the artifact's bytes: `utf-8` for text, `base64` for anything that is not valid UTF-8 text. Required whenever `content` is present, and not allowed without it *(v3.8.0)* |

---

## Integrity Model

HDF supports 4 trust levels for tamper detection:

| Level | Mechanism | Fields |
|-------|-----------|--------|
| 0 | None | *(default)* |
| 1 | Checksums | `integrity` on every document root; `originalChecksum`, `resultsChecksum` on evaluated baselines |
| 2 | Amendment chain | `previousChecksum` on overrides |
| 3 | Digital signatures | `signature` on amendments, evidence packages |

### Checksum Flow
1. **originalChecksum**: SHA-256 of the baseline definition file (immutable)
2. **resultsChecksum**: SHA-256 of raw results before amendments
3. **previousChecksum**: Links each override to the previous override (chain). Each amendment's checksum is recorded by the next one, so an in-place edit is detectable only for an amendment that has a later one chained to it; the final amendment, the document envelope, deleted trailing amendments, and a wholesale recompute of the chain are outside what it can detect. Use `signature` for non-repudiation. Omitted on the first amendment

---

## Cross-Document References

```
Plan ---- baselineRef ---------> Baseline
Plan ---- systemRef -----------> System
Plan ---- componentRef --------> Component (by UUID)
Results - planRef -------------> Plan
Results - systemRef -----------> System
Results - baselines[] ---------> Baseline (embedded, not referenced)
Results - components[] --------> Component (embedded)
Amendments - systemRef --------> System
Amendments - componentRef -----> Component (by UUID)
Amendments - inheritedFrom ----> Component (by UUID)
Evidence Package - systemRef --> System
Evidence Package - planRef ----> Plan
Evidence Package - componentRef -> Component (by UUID, on Content_Reference)
Results - derivation.seed.uri -> Results (the seed snapshot of a reconciled document)
System - dataFlows[].from/to --> Component (by UUID)
System - controlDesignations --> Component (by UUID, providedBy/inheritedBy)
```

All `*Ref` fields are URI-reference strings (relative path, absolute URI, or fragment identifier) unless noted as UUID. Component references use `componentId` (UUID) for local binding. The `baselines[]` and `components[]` relationships in Results are composition — they embed the data rather than referencing external documents.

---

## Schema Compliance

All schemas use JSON Schema draft 2020-12 with `"unevaluatedProperties": false` — documents containing unknown fields are invalid. Tool-specific data should go in `extensions.passthrough` where available; `extensions` itself is closed to any key other than `passthrough` and `rawSourceArtifacts`.

Schemas are published at `https://mitre.github.io/hdf-libs/schemas/` and distributed as bundled JSON files in the `hdf-schema` package.

## HDF Libraries

| Package | Language | Purpose |
|---------|----------|---------|
| `hdf-schema` | TS/Go | JSON schemas, generated types, validation helpers |
| `hdf-validators` | TS/Go | Validate documents against HDF schemas |
| `hdf-converters` | TS/Go | Convert 30+ security tool formats to/from HDF |
| `hdf-parsers` | TS/Go | Parse and flatten HDF documents |
| `hdf-mappings` | TS/Go | CCI, CWE, OWASP, NIST framework mappings |
| `hdf-generators` | TS/Go | Generate scanner profile stubs from HDF Baselines |
| `hdf-diff` | TS/Go | Compare HDF documents, produce Comparison documents |
| `hdf-extension-graph` | TS | Resolve baseline overlay/extension dependency chains |
| `hdf-utilities` | TS | Shared utilities: XML parsing, HTML stripping, hashing |
| `hdf-cli` | Go | CLI tool: `hdf validate`, `hdf convert`, `hdf query`, `hdf diff` |
