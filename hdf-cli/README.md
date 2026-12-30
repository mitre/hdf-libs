# hdf CLI

Command-line tool for validating, inspecting, querying, and converting Heimdall Data Format (HDF) files. Part of the [hdf-libs](https://github.com/mitre/hdf-libs) monorepo.

HDF (Heimdall Data Format) is a standardized JSON format for security assessment results. It normalizes outputs from vulnerability scanners, compliance checkers, configuration auditors, and cloud security tools into a unified schema that can be viewed in [Heimdall](https://github.com/mitre/heimdall2).

The CLI is **Go only, by design.** Most packages in this monorepo ship a TypeScript implementation alongside the Go one, and there is deliberately no TypeScript CLI: shipping a single static binary means a user needs no Node runtime and inherits no npm dependency tree at execution time. The TypeScript libraries remain the path for programmatic and web use.

## Table of Contents

- [Installation](#installation)
- [Terminology](#terminology)
- [Commands](#commands)
  - [validate](#validate) -- Validate an HDF file against the schema
  - [list](#list) -- Summarize a document, or list items with `--detail`
  - [query](#query) -- Search and filter requirements
  - [diff](#diff) -- Compare two HDF documents
  - [events](#events) -- Derive, fold, and apply requirement-change events
  - [convert](#convert) -- Convert between formats
  - [system](#system) -- View and manage HDF system documents
  - [plan](#plan) -- View and manage HDF assessment plans
  - [amend](#amend) -- Apply, list, and verify amendments (waivers/attestations)
  - [enrich](#enrich) -- Attach external context (STIX CTI) to a document
  - [evidence](#evidence) -- Build and inspect evidence packages
  - [label](#label) -- Add, remove, or show labels on targets
  - [generate](#generate) -- Generate InSpec profiles, thresholds, and baseline upgrades
  - [fetch](#fetch) -- Fetch from live APIs
    - [fetch aws-config](#fetch-aws-config) -- AWS Config compliance data
    - [fetch aws-securityhub](#fetch-aws-securityhub) -- AWS Security Hub ASFF findings
    - [fetch defectdojo](#fetch-defectdojo) -- DefectDojo findings
    - [fetch gitlab](#fetch-gitlab) -- GitLab CI/CD security artifacts
    - [fetch gitlab-vulnerabilities](#fetch-gitlab-vulnerabilities) -- GitLab Vulnerability Report with triage state (Ultimate)
    - [fetch sonarqube](#fetch-sonarqube) -- SonarQube issues
    - [fetch splunk](#fetch-splunk) -- Splunk HDF events
  - [mcp](#mcp) -- Run the HDF MCP server (stdio transport)
  - [version](#version) -- Print version information
- [Global Flags](#global-flags)
- [Exit codes](#exit-codes)
- [Supported Conversions](#supported-conversions)
  - [To HDF](#to-hdf)
  - [From HDF](#from-hdf)
- [Credential Handling](#credential-handling)
- [Development](#development)
- [License](#license)

## Installation

### Pre-built binaries (recommended)

Download the latest release for your platform from [GitHub Releases](https://github.com/mitre/hdf-libs/releases). Binaries are available for:

- macOS (amd64, arm64)
- Linux (amd64, arm64)
- Windows (amd64)

Release assets are versioned, so set `VERSION` to the release you want (without the `v` prefix):

```bash
VERSION=3.9.0

# Example: download and install on macOS (Apple Silicon)
curl -sL https://github.com/mitre/hdf-libs/releases/download/v${VERSION}/hdf_${VERSION}_darwin_arm64.tar.gz | tar xz
sudo mv hdf /usr/local/bin/

# Linux (amd64)
curl -sL https://github.com/mitre/hdf-libs/releases/download/v${VERSION}/hdf_${VERSION}_linux_amd64.tar.gz | tar xz
sudo mv hdf /usr/local/bin/
```

Archive naming: `hdf_<version>_<os>_<arch>.tar.gz` (e.g., `hdf_3.7.2_darwin_arm64.tar.gz`).

### Build from source

**Requirements:** Go 1.27.5+, pnpm

```bash
# From the hdf-libs monorepo root
pnpm install
pnpm build        # builds schema types first, then the hdf binary

# Or build only the CLI
cd hdf-cli
go build -o hdf ./cmd/hdf
```

The binary is written to `hdf-cli/hdf`. Add it to your PATH or invoke it directly.

> `go install …@latest` is not supported: the CLI's `go.mod` uses local `replace` directives, so it's distributed as pre-built release binaries (goreleaser) or built from source as above.

## Terminology

| Term | Definition |
|------|-----------|
| **HDF** | Heimdall Data Format -- a JSON schema for security assessment data |
| **HDF Results** | An assessed HDF file containing pass/fail results for each requirement |
| **HDF Baseline** | An unassessed HDF file defining security requirements without results |
| **Requirement** | A single security check or control (called "control" in InSpec terminology) |
| **Baseline/Profile** | A named collection of requirements (e.g., "RHEL 8 STIG") |

## Commands

### validate

Validate an HDF results or baseline file against the JSON schema. Exit codes are listed under [Exit codes](#exit-codes): 0 when every file is valid, 1 when every file is invalid, 3 when some are.

```
USAGE
  hdf validate <file> [flags]

FLAGS
  -t, --type string          Schema type (auto-detected if omitted): results, baseline, comparison, system, plan, amendments, evidence-package, requirement-change-event
      --schema-ver string    HDF major schema version to validate against: 2 (legacy Heimdall/InSpec exec-json) or 3 (default, latest). Accepts 'hdf@2'/'hdf@3'; majors only.
  -q, --quiet                Suppress output on success (exit code only)
      --source-name string   Name to report for a document read from stdin; one line, no control characters (default "<stdin>")

Legacy HDF v2 documents (the InSpec exec-json profiles[]/platform shape SAF converters emit) can be validated directly with `--schema-ver 2`, rather than converting to v3 first.

EXAMPLES
  hdf validate results.json
  hdf validate baseline.json --type baseline
  hdf validate --json results.json          # machine-readable validation output
  cat results.json | hdf validate -         # read from stdin
  curl -s https://example.com/scan.json | hdf validate
```

Example output:

```console
$ hdf validate results.json
✓ results.json is a valid HDF results file
Agent-attributed overrides: 0

$ echo '{"not":"hdf"}' | hdf validate -
✗ <stdin> — input not recognized as any HDF document type
  Use --type to specify: results, baseline, comparison, system, plan, amendments, evidence-package, requirement-change-event
```

For a results document the success line is followed by `Agent-attributed overrides: N` -- the number of status overrides whose `appliedBy.type` is `agent`, so an auditor can see at a glance how much AI-attributed judgment a document carries. `--quiet` suppresses it, and `--json` reports it as the `agentOverrides` field.

#### validate threshold

Validate HDF results against compliance thresholds — the CI/CD compliance-gate companion to `hdf generate threshold`. Exit code 0 if all thresholds pass, 1 on any violation; a gate never exits 3, however many documents it was given (see [Exit codes](#exit-codes)).

```
USAGE
  hdf validate threshold <results.json> [flags]

FLAGS
  -T, --template stringArray   Threshold YAML template file (repeatable; every spec must pass)
  -I, --inline stringArray     Inline threshold, repeatable (e.g. "{compliance.min: 80}, {failed.total.max: 0}")
      --no-findings            Suppress the list of requirements printed under each violation
      --source-name string     Name to report for a document read from stdin; one line, no control characters (default "<stdin>")

EXAMPLES
  hdf validate threshold results.json -T threshold.yaml
  hdf validate threshold results.json -I "{compliance.min: 80}, {failed.total.max: 0}"
  cat results.json | hdf validate threshold - -T threshold.yaml --source-name grype.json

  # Several specs are a conjunction: every one is evaluated, the run fails if any
  # fails, and the violation names which. -T and -I may be combined, and one file
  # may hold several YAML documents (reported as policy.yaml#1, policy.yaml#2).
  hdf validate threshold results.json -T baseline.yaml -T repo-specific.yaml

  # A rule is a filter predicate plus a bound, for policies the count bounds and
  # controls lists cannot express — selecting by field rather than by id.
  # -I accepts anything a file accepts, so this is the same language either way.
  hdf validate threshold results.json \
    -I "{rules: [{name: nothing fails without a plan, where: {status: [failed], poams: none-valid}, max: 0}]}"
```

### list

Summarize an HDF results or system document, or expand a section to item-level detail with `--detail`. The default summary reports document counts, with components by type, and, for results, the status breakdown, compliance beside compliance on raw scan statuses, and the amendments behind each status — this replaces the former `info` and `stats` commands. Another document type is refused and names the command that reads it (`hdf amend list`, `hdf plan info`, `hdf evidence info`).

```
USAGE
  hdf list <file> [file...] [--detail <section>] [flags]
  (alias: hdf ls)

DETAIL SECTIONS by document type
  results:  requirements, baselines, components, amendments
  system:   components, dataFlows

  Short aliases: r (requirements), b (baselines), t/c (components),
    o (amendments), d (dataFlows)

FLAGS
  -s, --status string    Filter requirements by status: passed, failed, notApplicable, notReviewed,
                         error (not_applicable and not_reviewed also accepted). A value outside the
                         vocabulary is rejected, not matched against nothing. The listed forms are
                         rendered from the engine's vocabulary, so help and refusal cannot disagree.
  -a, --all              With --detail requirements, print a flat ID/Status/Title table instead of
                         grouping by status. No effect on the summary or on any other section.
      --expiring-within int
                         Summary: count governing amendments that lapse within this many days
                         (default 30). A negative value is refused.

EXAMPLES
  hdf list results.json                              # summary (counts + status breakdown)
  hdf list results.json --detail requirements        # list individual requirements
  hdf list results.json --detail requirements -s failed
  hdf list results.json --detail amendments          # list applied waivers/attestations
  hdf list system.json --detail components           # list system components
  hdf list results.json --json
```

Example output, from the shared fixture `hdf-fixtures/results/inspec-multilayered.json` (the detail listing is cut to its first rows):

```console
$ hdf list hdf-fixtures/results/inspec-multilayered.json
Baselines:    5

Requirements: 1603

Components:   1
  host              1

Statuses:
  ✓ passed          134
  ✗ failed          273
  ! error           0
  ○ not_applicable  0
  ? not_reviewed    1196

Amendments:   0 applied
  expired           0
  expiring ≤30d     0

Compliance:   8.36% (raw 8.36%)

$ hdf list hdf-fixtures/results/inspec-multilayered.json --detail requirements -s failed
Requirements: 273

ID         Status  Title
---------  ------  ------------------------------------------------------------
SV-257777  failed  RHEL 9 must be a vendor-supported release.
SV-257777  failed  RHEL 9 must be a vendor-supported release.
V-242387   failed  The Kubernetes Kubelet must have the read-only port flag ...
V-242391   failed  The Kubernetes Kubelet must have anonymous authentication...
```

This is `hdf-fixtures/results/merge-grype.json` after `hdf amend apply` with `hdf-cli/cmd/hdf/cmd/testdata/threshold-smoke-amendments.json`:

```console
$ hdf list amended.json
Baselines:    1

Requirements: 26

Components:   1
  containerImage    1

Statuses:
  ✓ passed          4  (1 by attestation, 2 by inherited, 1 by waiver)
  ✗ failed          6  (2 by poam)
  ! error           0
  ○ not_applicable  2  (2 by falsePositive)
  ? not_reviewed    14

Amendments:   8 applied
  attestation       1
  falsePositive     2
  inherited         2
  poam              2
  waiver            1
  expired           0
  expiring ≤30d     0

Compliance:   16.67% (raw 0.00%)
```

The Amendments block counts each requirement under the amendment that governs it, the most recent one in force and the rule `hdf query --disposition` uses. Each status line names the amendment that set the status, or the governing one where none did, so a POA&M appears under `failed`. The two differ only when a newer entry that sets no status governs: a POA&M added after a false positive counts as `poam` in the block and as `falsePositive` on the `not_applicable` line. `expired` counts amendments present but lapsed, so no longer applied. `--json` adds the effective compliance as `compliance` (16.67 here) and the remaining numbers as an `amendments` object:

```json
"amendments": {
  "applied": 8,
  "byType": { "attestation": 1, "falsePositive": 2, "inherited": 2, "poam": 2, "waiver": 1 },
  "byEffectiveStatus": {
    "failed": { "total": 6, "byType": { "poam": 2 } },
    "notApplicable": { "total": 2, "byType": { "falsePositive": 2 } },
    "notReviewed": { "total": 14, "byType": {} },
    "passed": { "total": 4, "byType": { "attestation": 1, "inherited": 2, "waiver": 1 } }
  },
  "expired": 0,
  "expiringWithin": { "days": 30, "count": 0 },
  "rawCompliance": 0
}
```

### query

Search and filter controls by status, severity, framework mapping, tags, and free text. Multiple filters combine with AND logic.

```
USAGE
  hdf query <file> [flags]

FLAGS
  -s, --status stringArray     Filter by status (repeatable, OR logic): passed, failed, notApplicable,
                               notReviewed, error (not_applicable and not_reviewed also accepted)
      --severity stringArray   Filter by severity (repeatable, OR logic): critical, high, medium, low, informational
      --impact string          Filter by EFFECTIVE impact — the score after any governing impact
                               override (e.g., ">0.5", ">=0.7", "0.5")
      --raw-impact string      Filter by the requirement's own impact, ignoring overrides. Same
                               comparison grammar; the pair expresses policies like "an override
                               may not move a critical below 0.7"
      --cvss string            Filter by CVSS score — computedScore where a consumer recomputed
                               one, else baseScore; a requirement with several CVSS entries
                               resolves to its highest (e.g., ">=7")
      --epss string            Filter by EPSS exploit probability — the score, NOT the
                               percentile rank (e.g., ">=0.5")
      --kev string             Filter by CISA Known Exploited Vulnerabilities membership:
                               true or false. false includes findings carrying no KEV data
      --cwe stringArray        Filter by CWE id (repeatable, OR logic). CWE-79, "CWE 79" and
                               cwe79 are one value. Reads the first-class cwe[] field only and
                               never tags.cwe, so a SARIF-derived document matches nothing
                               until the SARIF converter populates cwe[]
      --cci stringArray        Filter by CCI identifier (repeatable, OR logic; e.g., CCI-000366)
      --nist stringArray       Filter by NIST control (repeatable, OR logic). Exact by default, so
                               AC-2 reaches neither AC-2 (1) nor CM-6 b; a * or ? wildcard globs —
                               AC-2* for one control's enhancements and sub-parts, AC-* for the family
      --id string              Filter by requirement ID, STIG ID, GID, or group title (exact; * or ? globs)
  -t, --tag stringArray        Filter by tag key:value (repeatable, OR logic; e.g., severity:high)
      --status / --severity    A value outside the vocabulary is rejected, not matched against nothing.
                               not_applicable and notApplicable are one value; the pre-3.7 severity
                               "none" still names informational.
      --disposition stringArray  Filter by what governs the requirement — the most recently applied
                               non-expired override or POA&M, where a governing plan reports "poam"
                               (repeatable, OR logic): waiver, attestation, poam, inherited,
                               falsePositive, riskAdjustment, operationalRequirement (false_positive
                               also accepted)
      --poam-type stringArray  Filter by the KIND of the governing POA&M (repeatable, OR logic):
                               remediation, mitigation, riskAcceptance, vendorDependency.
                               disposition reports every governing plan as "poam"; this names
                               which kind it is, and reads the GOVERNING plan only
      --poams string           Filter by remediation-plan validity: valid (a POA&M still in force) or
                               none-valid (none, an empty list, or only lapsed ones)
      --search string          Search requirement id, title, and description (case-insensitive
                               substring). It does not read code.
  -p, --baseline string        Filter by profile name
      --baseline-label stringArray  Filter by the BASELINE's labels as key:value (repeatable, OR logic;
                               glob allowed on the value, e.g. environment:prod*). Labels say which
                               system, component or environment a baseline covers. A baseline carrying
                               no labels matches nothing — an absent label is not a wildcard.
  -c, --count                  Show only the count of matching controls
  -l, --limit int              Limit number of results (0 = unlimited)

Repeatable filters (`--status`, `--severity`, `--cci`, `--nist`, `--tag`,
`--disposition`) OR their own values together; different filter types combine with AND.

`--status` reports EFFECTIVE status, so a requirement with a governing waiver is
already off `failed` before the filter sees it. `--disposition` names the type of
the most recent non-expired override of any kind — which is not always the one
that set the status, since an override carrying only an impact governs the
disposition without touching the status — and `--poams` reports whether a
remediation plan is still in force — `none-valid` deliberately covers "no POA&M", "an empty list" and "only
lapsed ones" as one condition, because a plan that has expired is not a plan.

EXAMPLES
  hdf query results.json --status failed
  hdf query results.json --status failed --severity high
  hdf query results.json --nist "AC-2"
  hdf query results.json --cci CCI-000366
  hdf query results.json --id V-230221
  hdf query results.json --id '*CVE-2022-27943'   # a glob reaches a converter's prefixed id
  hdf query results.json --tag "severity:high"
  hdf query results.json --search "password policy"
  hdf query results.json --disposition waiver --severity critical
  hdf query results.json --status failed --poams none-valid
  hdf query results.json --impact ">0.5" --status failed
  hdf query results.json --status failed --count
  hdf query results.json --limit 20 --status failed
```

Example output:

Run on `hdf-fixtures/results/inspec-multilayered.json`, the same document as the `list` example:

```console
$ hdf query inspec-multilayered.json --status failed --limit 5
Found 5 matching requirement(s):

ID         Status  Severity  Title
---------  ------  --------  -------------------------------------------------------
SV-257777  failed  INFO      RHEL 9 must be a vendor-supported release.
SV-257777  failed  INFO      RHEL 9 must be a vendor-supported release.
V-242387   failed  HIGH      The Kubernetes Kubelet must have the read-only port ...
V-242391   failed  HIGH      The Kubernetes Kubelet must have anonymous authentic...
V-242392   failed  HIGH      The Kubernetes kubelet must enable explicit authoriz...

$ hdf query inspec-multilayered.json --status failed --count
273
```

### diff

Compare two HDF documents and classify each requirement as fixed, regressed, unchanged, updated, new, or absent. Results documents are compared temporally; system documents by component drift. Document type is auto-detected.

```
USAGE
  hdf diff <old-file> <new-file> [flags]

FLAGS
  -f, --format string      Output format: table, json, markdown (default "table")
  -o, --output string      Write output to file instead of stdout
      --stat               Summary counts only (like git diff --stat)
      --all                Include unchanged requirements/components in output
      --name-only          List only changed requirement IDs
      --group-by string    Group results by label key (e.g., baseline)
      --regressed          Show only regressions (also --fixed, --new, --absent)
  -q, --quiet              Suppress output, return exit code only
      --exit-code          Accepted for compatibility; changes nothing (0/1 is always on)
      --detailed-exitcode  Nuanced codes: 10=fixes, 11=regressions, 12=mixed, 13=baseline, 14=drift
      --system string      System document for component-aware comparison
      --sbom               Treat inputs as CycloneDX/SPDX SBOM documents

EXAMPLES
  hdf diff old-scan.json new-scan.json
  hdf diff old-scan.json new-scan.json -f markdown -o report.md
  hdf diff old-scan.json new-scan.json --regressed
  hdf diff old-scan.json new-scan.json --name-only
  hdf diff old-scan.json new-scan.json --group-by baseline
  hdf diff old-scan.json new-scan.json --detailed-exitcode   # exit code encodes outcome
  hdf diff --sbom old.cdx.json new.cdx.json
```

Example output:

```console
$ hdf diff old-scan.json new-scan.json
HDF Comparison: old-scan.json → new-scan.json

ID       Title                          Old Status  New Status  State
-------  -----------------------------  ----------  ----------  ---------
REQ-001  Test Requirement               passed      failed      regressed
REQ-002  Audit logging must be enabled  -           passed      new

Summary: 0 fixed, 1 regressed, 1 new, 0 absent, 0 unchanged, 0 updated (2 total)
```

**Exit codes.** `hdf diff` exits 0 when the documents are identical and 1 when they differ, as GNU diff does, whatever flags are passed; `--exit-code` is accepted and changes nothing. A script running under `set -e` that only wants the report must therefore allow for 1. A diff that cannot run at all (a missing file, a document it cannot parse) also exits 1, so in this mode 1 does not tell a failure from a difference. `--detailed-exitcode` replaces the 0/1 verdict and keeps 1 for failure alone:

| Code | `--detailed-exitcode` meaning |
|------|---------|
| `0` | Identical |
| `1` | The diff could not read its inputs (a missing file, a document it cannot parse) |
| `10` | Fixes only |
| `11` | Regressions only |
| `12` | Both fixes and regressions |
| `13` | Baseline changed: only new or absent requirements |
| `14` | Metadata drift only: no status changed |

```bash
# Produce a report whatever changed, but fail the job if the diff itself fails.
hdf diff old-scan.json new-scan.json --detailed-exitcode > report.txt; rc=$?
[ "$rc" -eq 0 ] || [ "$rc" -ge 10 ]
```

### events

Batch operations over the HDF requirement-change-event stream (continuous monitoring): `derive` emits one NDJSON `Requirement_Change_Event` per requirement whose effective posture moved between two same-target results documents; `fold` materializes an event batch into a `systemDrift` hdf-comparison; `apply` reassembles the reconciled hdf-results (seed + events), stamped with a `derivation` block so it never masquerades as scanner output.

Every invocation is stateless and deterministic: event identity is a UUIDv5 over the entity key + sequence + the next document's timestamp — identical inputs produce byte-identical events. Sequencing across repeated derive runs is the caller's job (`--start-sequence`); fold and apply read events from any number of batch-file arguments or stdin, in any order — the fold contract ((source, eventId) dedup, per-key sequence as the only ordering authority) makes multi-batch delivery order-independent. Chain anomalies (gaps, duplicate keys, unknown tombstones) are warnings on stderr, never silent and never fatal.

```
USAGE
  hdf events derive --prev <results.json> --next <results.json> [flags]
  hdf events fold   --seed <results.json> [events.ndjson ...] [flags]
  hdf events apply  --seed <results.json> [events.ndjson ...] [flags]

DERIVE FLAGS
      --system-ref string      System document reference for the entity key (required)
      --component-id string    Component UUID (default: the next document's sole component)
      --source string          Producer URI recorded in the envelope
      --start-sequence int     Sequence assigned to the first emitted event (default 1)
      --schema-ref string      Optional schemaRef URI stamped on every event
  -o, --output string          Output file (default: stdout)

FOLD / APPLY FLAGS
  -o, --output string          Output file (default: stdout)
      --seed-uri string        (apply) Seed URI for the derivation block (default: the --seed path)
      --source string          (apply) Stream source for the derivation block (default: first event's source)

EXAMPLES
  hdf events derive --prev monday.hdf.json --next tuesday.hdf.json \
    --system-ref prod.hdf-system.json --component-id 6e0f2a3b-9c01-4d5e-8f7a-1b2c3d4e5f60 \
    -o events.ndjson
  hdf events fold --seed monday.hdf.json events.ndjson -o drift.comparison.json
  hdf events apply --seed monday.hdf.json batch-1.ndjson batch-2.ndjson -o reconciled.hdf.json
  cat events.ndjson | hdf events apply --seed monday.hdf.json -o reconciled.hdf.json
```

A complete runnable example — a live container scanned with a MITRE SAF STIG baseline, driven through seed → drift → derive → apply → amendment → chaos → re-center — lives at [mitre/hdf-conmon-demo](https://github.com/mitre/hdf-conmon-demo).

Example loop (real output):

```console
$ hdf events derive --prev scan-before.json --next scan-after.json \
    --system-ref prod.hdf-system.json --component-id 6e0f2a3b-... -o events.ndjson
$ cut -c1-80 events.ndjson | head -2
{"after":[{"descriptions":[{"data":"The system must disable root SSH login","lab
{"after":[{"descriptions":[{"data":"The audit subsystem must be active","label":
$ hdf events apply --seed scan-before.json events.ndjson -o reconciled.hdf.json
$ hdf validate reconciled.hdf.json
✓ reconciled.hdf.json is a valid HDF results file
```

Because `reconciled.hdf.json` is a results document, `hdf validate` also prints the `Agent-attributed overrides: N` readout described under [validate](#validate); the count depends on the overrides carried by the applied events.

### convert

Convert security assessment data between HDF and other formats. Supports auto-detection, explicit `--from`/`--to` flags, stdin, and stdout.

```
USAGE
  hdf convert <file> -o <output>                        # Auto-detect format
  hdf convert --from <source> <file> -o <output>        # Explicit source format
  hdf convert --from <source> --to <dest> <file> -o <output>  # Explicit both
  hdf convert <file>                                     # Auto-detect, stdout
  hdf convert <file> [file...] -o <output-dir>/          # Bulk convert to a directory
  hdf convert <file|dir> [...] --to html -o <file>       # Several HDF results in one combined HTML report
  hdf convert --from <source>@<version> <file>           # Select a schema version
  cat scan.json | hdf convert -                          # stdin

INPUT/OUTPUT
  <file>      File path or "-" for stdin
  <dir>       With --to html: every HDF results document under the directory, searched
              recursively; other files there are passed over and counted on stderr
  -o <output> Output file path; defaults to stdout if omitted
  -o <dir>/   One output per input, named after the input file; inputs that share a file
              name are each numbered in argument order (results.1, results.2)

FLAGS
      --from string           Source format (auto-detected if omitted)
      --to string             Destination format (default: hdf)
      --catalog string        OSCAL catalog JSON path (required for oscal-profile → HDF Baseline)
      --component-id string   Set componentId (a UUID) on all components in the output (--to hdf only;
                              warns and still writes when the converter emits no components)
      --labels strings        Labels applied to all targets, --to hdf only (key=value, e.g. --labels system=Portal,env=prod)
      --system string         hdf-system file (.json, .yml or .yaml) whose labels and externalIds are written onto
                              the results, --to hdf only (default: $HDF_SYSTEM_FILE when set)
      --nist-rev int          NIST 800-53 revision for emitted control tags (4 or 5; default 5)
      --report-type string    Detail level for --to html: executive, manager or administrator (default administrator)
      --baseline string       Export only the baseline with this name, for targets that write one report per scan such
                              as --to gitlab-sast (default: every baseline)
      --gitlab-hdf-details    With --to gitlab-sast, gitlab-dependency-scanning or gitlab-container-scanning, carry
                              each requirement in details["hdf"] on its first finding, so the report converts back
                              to the same HDF; GitLab shows it on the vulnerability page
      --project-root string   With --to gitlab-sast or gitlab-codequality, the checkout an absolute path or file URI
                              is written relative to, since GitLab links only repository paths; one outside it is
                              written without its leading / or drive and named in a warning (default: $CI_PROJECT_DIR
                              when set)
      --trust-report-overrides
                              With --from gitlab, keep the overrides a report carries in details["hdf"], which are
                              otherwise dropped because anyone can edit a report
      --nist-strict           Fail if input references rules mapped only at a different NIST revision
      --no-validate           Skip schema validation of converter output before writing
  -f, --force                 Allow overwriting the input file with output

EXAMPLES
  hdf convert scan.nessus -o results.json
  hdf convert --from oscal-profile profile.json --catalog catalog.json -o baseline.json
  hdf convert --from nessus scan.nessus -o results.json
  hdf convert --from sarif findings.sarif -o results.json
  hdf convert --from gosec gosec-output.json -o results.json
  hdf convert --from semgrep semgrep.json --system system.yml -o results.json
  hdf convert --from grype grype-output.json -o results.json
  hdf convert --from snyk snyk-output.json -o results.json
  hdf convert --from trufflehog secrets.json -o results.json
  hdf convert --from xccdf xccdf-results.xml -o results.json
  hdf convert --from gitlab gl-sast-report.json -o results.json
  hdf convert --from junit test-results.xml -o results.json
  hdf convert --from zap zap-report.json -o results.json
  hdf convert --from legacyhdf old-scan.json -o new-scan.json
  hdf convert --from hdf --to csv results.json -o controls.csv
  hdf convert --from hdf --to xml results.json -o controls.xml
  hdf convert results.json --to html -o report.html
  hdf convert results.json --to html --report-type manager -o report.html
  hdf convert results.json --to gitlab-sast -o gl-sast-report.json
  hdf convert grype.hdf.json --to gitlab-container-scanning -o gl-container-scanning-report.json
  hdf convert results.json --to gitlab-codequality -o gl-code-quality-report.json
  hdf convert scan1.json scan2.json --to html -o report.html     # one combined report
  hdf convert scans/ --to html -o report.html                    # every results document under scans/
  cat scan.json | hdf convert --from sarif - -o output.json
```

Example output:

```console
$ hdf convert compliance.nessus -o results.json
Detected: Nessus 2 (confidence: 100%)
compliance.nessus: 5 requirements, matching the input's Nessus report items

$ hdf convert --from nessus compliance.nessus -o results.json
compliance.nessus: 5 requirements, matching the input's Nessus report items

$ hdf validate results.json
✓ results.json is a valid HDF results file
Agent-attributed overrides: 0
```

On auto-detection the source format and a confidence score are reported on the `Detected:` line; an explicit `--from` skips only that line. Both forms write to `-o` (or stdout) and print the per-file `<file>: N requirements, ...` summary on stderr whenever the converter declares how many requirements its input must yield; if the produced count differs, the conversion is refused and no output is written.

See [Supported Conversions](#supported-conversions) for the full list.

#### convert with a system file

A pipeline that keeps an hdf-system document in its repository can have every
results document it writes carry the system's labels and external IDs (an eMASS
id, a CMDB item) instead of typing them into each job. `--system <file>` reads the
document from `.json`, `.yml` or `.yaml`, chosen by extension, and validates it
against the hdf-system schema; a file that is not one is an error naming it. In
YAML every string field keeps its source text, so an unquoted `aws: 012345670123`
stays that string. A YAML file that could mean something its JSON twin cannot is
refused: an anchor, alias or merge key (`<<`), a duplicate key, an explicit tag
such as `!!str`, a non-string map key, or a second document. When `--system` is
not given, `$HDF_SYSTEM_FILE` names the file, so a shared CI include can turn it
on for every job; `--system ""` turns it off.

- The system's root `labels` and `externalIds` go to the results root, even when
  the results have no components (semgrep, gosec, sarif and others write none).
  They are not copied into the components.
- Each results component is matched to one system component: by the same
  `componentId`, else by the system component's `targetSelector` read as
  `labels.<key>` pairs that must all equal the results component's labels, else by
  the system's only component. A matched component gets that component's `labels`
  and `externalIds`. One that matches none, or several, gets none, with a warning
  naming it. A selector key of any other form makes the selector match nothing, with
  a warning; a system with one component still matches through the last rule.
- At a component, a value from `--labels` wins, then the value already in the
  converted document (the one the scanner reported), then the system file. Each
  conflict keeps the winning value and is named in a warning, which calls the
  middle one "the document's value". At the root, the converted document's own value wins.
- `--labels`, `--component-id` and the system file are applied in that order, and
  before the `--to hdf@2` version step, so a matched `componentId` or selector can
  use them and a v2 document carries them in `passthrough`: the components in
  `passthrough.hdf_components`, the root `labels`, `externalIds` and `systemRef` in
  `passthrough.hdf_root`. Converting that v2 document back to v3 restores both. A
  v3 input whose `extensions.passthrough` already holds `hdf_root` is refused.
- A conversion that writes another HDF document type, such as a baseline, is left
  as it is with a warning. For a non-HDF target `--system` is refused and
  `$HDF_SYSTEM_FILE` is not read.

```console
$ hdf convert --from msft-defender-endpoint sample.json --system system.yml -o results.json
Warning: results component "server02.corp.contoso.com": matches no system component, so only the system's root values apply
```

The other warnings name the value that was kept and the one that was not:

```console
Warning: results component "<name>": label "team" keeps the --labels value "security" over the system file's "platform"
Warning: results component "<name>": label "registry" keeps the document's value "https://registry.hub.docker.com" over the system file's "registry.example.gov"
Warning: results root: label "system" keeps the document's value "Heimdall-Staging" over the system file's "Heimdall-Prod"
Warning: system component "<name>": targetSelector key "image" is not of the form labels.<key>, so the selector matches nothing
Warning: the system file was not applied: document is not an hdf-results document
```

`--labels` warns the same way when it replaces a value the converter wrote:
`results component "<name>": label "registry" takes the --labels value
"registry.example.gov" over the scanner's "https://registry.hub.docker.com"`.

#### convert --bundle

Deliver one HDF assessment as searchable ECS, Splunk or OCSF findings together
with its exact original source in a standard evidence-package ZIP:

```bash
hdf convert results.json --to ecs --bundle -o export.zip
```

Use `--to splunk` or `--to ocsf` for the other targets. The deterministic archive
contains `evidence-package.json`, `events.ndjson`, byte-identical `source.json`
and the existing SIEM `manifest.json`. The package records explicit SHA512
checksums for all three artifacts. Empty assessments retain all four files,
including a zero-byte event stream. No timestamp, system identity or completeness
claim is invented for the package.

Bundle mode requires one local source file and a file output. Directories,
multiple inputs, stdin and transformation flags such as `--from`, `--force`,
`--labels` and `--nist-rev` are rejected. `--overwrite` replaces an existing
archive but never the input or its filesystem aliases; it requires `--bundle`.
The archive is staged beside `-o` and published complete, the same way `hdf evidence
bundle` publishes one: `--output-access private` (the default) or `inherit` sets who
may read it, an `-o` that already exists or appears during the run is refused unless
`--overwrite` is passed, and a failed run leaves `-o` untouched. [`evidence`](#evidence)
describes what each access mode checks on Linux, macOS and Windows, and which
filesystems cannot publish without `--overwrite`. Archive permissions do not travel
inside the ZIP; move it between jobs with an authenticated artifact transfer.
Ordinary conversion is unchanged, including for an input file named `bundle`.

#### evidence resolve

Verify the selected packaged export and recover the complete original source:

```bash
unzip export.zip -d retained
head -n 1 retained/events.ndjson > retained/event.json
hdf evidence resolve retained/evidence-package.json --event retained/event.json > recovered.json
cmp retained/source.json recovered.json
```

This example requires at least one finding. Empty assessments have no event to
resolve; their source remains in the archive and can be verified with
`hdf evidence info retained/evidence-package.json --verify --require-checksums --require-reachable`.

Recovery validates the package, selects one registered SIEM profile, verifies
the source/events/manifest checksums and compares the finding's preserved
requirement with its original occurrence. It writes the exact source bytes to
stdout only after success. Missing or changed artifacts, unsupported checksums,
wrong types/formats, ambiguous references and record disagreements fail.

A package with multiple exports requires `--manifest` naming one registered
package-relative profile URI. Keep each export in its own directory. References
decode percent escapes exactly once, must agree between package and manifest,
and remain within the package directory. Size limits and the configured symlink
policy apply to all reads. Recovery does not fetch URLs or extract archives.
It verifies the selected export, not unrelated package contents or completeness.
Use `evidence info --verify` for whole-package verification.

`--event` takes one complete event in the exporter's shape, not a vendor search
response. For Elasticsearch, retain the raw `_source` JSON. For Splunk, retain
the decoded `_raw` string and wrap that JSON as `{"event":<raw JSON>}` without
parsing and reserializing its inner numbers. OCSF uses its complete event. Do not
round numeric tokens through ordinary JavaScript object parsing before recovery.

Retain the package and its artifacts for the lifetime of the finding events.
NDJSON alone cannot recover baseline and document context. Checksums establish
consistency with the supplied inventory, not authenticity of an unsigned
package. Signatures are retained but not authenticated; source data is not
automatically redacted. Shell redirection creates or truncates its destination
before the command runs, so use a new recovery filename, never `source.json`.
The initial `legacy-additive/1` profile retains native projections and legacy
repeated fields. Real SIEM ingestion/readback remains separate integration
verification.

### system

View and manage HDF **system** documents — a system's authorization boundary, components, baselines, and data flows.

```
USAGE
  hdf system <subcommand> <file> [flags]

SUBCOMMANDS
  create            Bootstrap a system document from a results file or SBOM (positional input; --from only verifies a detected BOM format)
  info              Summarize a system document
  add-component     Add a component from an SBOM
  update-component  Update a component's SBOM reference
  set               Set/unset top-level fields

EXAMPLES
  hdf system create results.json --name "Portal Prod" -o portal.hdf-system.json
  hdf system info portal.hdf-system.json
  hdf system info portal.hdf-system.json --json
```

`hdf system create` takes its input as a positional file path or URL and auto-detects the format. Its `--from` flag (`cyclonedx | spdx | cyclonedx-mlbom | spdx-ai`) does not select a parser the way `hdf convert --from` does: it only asserts that the detected BOM format matches, and the command fails if it does not.

`hdf system update-component --component-name <name>` selects the component to refresh, and the name must match exactly one: a component name is a label, not identity (`componentId` is), so a document may legitimately carry two components with the same name, and an ambiguous name is refused before anything is written rather than refreshing whichever came first. Omit `--component-name` to reconcile every subject by its stable `boms[].uniqueId`. `hdf label set/remove --component-name` applies the same rule through the same selector, with the same message.

Example output:

```console
$ hdf system info portal-prod.hdf-system.json
System: Portal Prod
System ID: aaaaaaaa-1111-2222-3333-444444444444

Components (2):
  WebTier (application)
    Baselines: RHEL9-STIG
  DatabaseTier (application)
    Baselines: PostgreSQL-STIG
```

### plan

View and manage HDF **assessment plan** documents — which baselines run against which targets, with resolved inputs and scheduling.

```
USAGE
  hdf plan <subcommand> <file> [flags]

SUBCOMMANDS
  create   Create an assessment plan
  info     Summarize a plan document
  set      Set/unset top-level fields

EXAMPLES
  hdf plan info quarterly-plan.hdf-plan.json
  hdf plan info quarterly-plan.hdf-plan.json --json
```

Example output:

```console
$ hdf plan info quarterly-plan.hdf-plan.json
Plan: portal-prod-assessment-plan
ID: 4737569f-8bb5-49b1-8e3a-3586a88d092e
Type: automated
System: system.json

Assessments (2):
  1. Baseline: RHEL9-STIG
  2. Baseline: PostgreSQL-STIG
```

### amend

Apply, list, and verify HDF **amendments** — standalone waiver / attestation / POA&M documents that modify requirement compliance status in results.

```
USAGE
  hdf amend <subcommand> [flags]

SUBCOMMANDS
  apply    Merge amendments into a results file (sets effectiveStatus); refuses
           a document that does not verify
  create   Create waivers, attestations, and other amendments
  draft    Scaffold an incomplete amendments draft from a results file.
           --status accepts the same vocabulary as `hdf list`/`hdf query`
           (passed, failed, notApplicable, notReviewed, error; not_applicable
           and not_reviewed also accepted) and rejects anything outside it
           before reading the input, rather than writing a draft with no stubs.
  list     List amendments in an amendments file
  verify   Verify amendment structure, expiration, and chain integrity
  set      Set/unset top-level fields

EXAMPLES
  hdf amend apply --results results.json --amendments waivers.json -o merged.json
  hdf amend apply --results results.json --amendments waivers.json -o merged.json --require-match   # fail if nothing matched
  hdf amend list waivers.json
  hdf amend verify waivers.json                     # structure, expiry, chain
  hdf amend verify waivers.json results.json         # also check against results
```

Example output:

```console
$ hdf amend list waivers.json
Amendments: Q1 Waivers
System: portal-prod.hdf-system.json

Amendments (1):
Requirement  Type    Status  Impact  Expires     Reason
-----------  ------  ------  ------  ----------  ---------------------
AC-1         waiver  passed          2099-12-31  Risk accepted per ATO

$ hdf amend verify waivers.json
Total amendments: 1
Valid:            1
Expired:          0
Invalid:          0
Chain:            not established

All amendments are valid.
```

`verify` exits non-zero when any amendment is expired, structurally invalid, or
when the `previousChecksum` chain is broken. An expired amendment is a failure,
not a warning, and no flag makes one pass — so the command is safe to wire
directly into CI as a gate. `apply` refuses the same documents rather than
merging them, as does the `hdf_apply_amendment` MCP tool.

### enrich

Overlay an **enrichment source** onto an HDF document, attaching inert `externalReferences[]` to it. Enrichment is informational **by default** — it adds context and never changes a finding's status or impact unless `--recompute-cvss` is passed. Positional parity with `convert`: `<document> <source>`, with `--from` as the optional format assertion.

Accepts the four document types that declare `externalReferences` and can carry enrichment: **results, system, plan and comparison**. A results document is matched by CVE, so a reference lands on the findings citing it and anything unmatched lands at the root; the other three have no findings to match on, so every reference lands at the root and nothing is invented to hang one from. The command reports how many landed where. An **evidence package** also declares the field, but `hdf evidence add-reference` owns that array on that type, so `enrich` refuses one and points there — two commands writing one field on one document is an ambiguity worth refusing. A **baseline** and an **amendments** document declare no `externalReferences` at all and are refused with that reason.

`--recompute-cvss` is **results-only**: it authors a `riskAdjustment` on a finding, and the other three types have no findings to apply one to, so the flag is refused rather than silently ignored.

```
USAGE
  hdf enrich <document> <source> [flags]

FLAGS
  --from string           Enrichment source format (auto-detected if omitted; e.g. stix)
  --recompute-cvss        Also author an E:H CVSS riskAdjustment on exploited, 3.1-base-vector findings
  -o, --output string     Output file (default: stdout)

EXAMPLES
  hdf enrich results.json log4shell-bundle.json -o enriched.json       # auto-detect STIX
  hdf enrich system.json cti-bundle.json -o enriched.json              # attaches at the root
  hdf enrich results.json feed.json --from stix -o enriched.json        # assert the format
  hdf enrich results.json bundle.json --recompute-cvss -o enriched.json # + CVSS E:H recompute
  hdf enrich results.json bundle.json                                   # write to stdout
```

Supported sources: **stix** (a STIX 2.1 bundle, `{type:"bundle", objects:[…]}`). A CVE-bearing STIX object attaches to the finding whose requirement ID is that CVE; everything else (non-CVE objects, and CVEs with no matching finding) attaches to the document root — which is where everything lands for a system, plan or comparison document, since those have no findings to match. Each reference carries the raw STIX object losslessly in `document`.

With **`--recompute-cvss`**, when a matched STIX object shows active exploitation (a sighting, a `targets`/`exploits` relationship, or an indicator/report reference) and the finding carries a CVSS **3.1** base vector, an inline `riskAdjustment` is authored: Exploit Maturity `E:H` is applied and the Threat score recomputed via the CVSS engine, with `impact.value = computedScore/10` and an `externalReferences[]` back to the STIX source. Findings with no base vector, or a CVSS **4.0** base vector, are left unchanged (no fabrication). Enrichment without `--recompute-cvss` never changes status or impact.

### evidence

Build and inspect HDF **evidence packages** — bundles of references to all HDF documents for audit, authorization, and compliance review.

```
USAGE
  hdf evidence <subcommand> <file> [flags]

SUBCOMMANDS
  build         Bundle HDF documents into an evidence package
  info          Summarize an evidence package; --verify also checks it
  export        Export package documents to another format
  set           Set/unset top-level fields
  add-evidence  Reference external native-format evidence (logs/telemetry) by uri + hash + format
  add-reference Reference inert external context (CTI/STIX, advisories, BOMs); alias add-ref
  update        Record newer results in an existing package, keeping its identity and history
  bundle        Bundle a package and every document it references into one portable archive
  resolve       Verify a packaged SIEM finding and recover its original HDF source
                (documented under `convert` above, since it reads a SIEM export)

EXAMPLES
  hdf evidence build --system system.json --results r1.json --results r2.json -o q1.hdf-evidence-package.json
  hdf evidence build --system system.json --results "scans/*.json" --plan q3-plan.json --baseline rhel9.json -o q1.hdf-evidence-package.json
  hdf evidence build --results "scans/*.json" -o lib.hdf-evidence-package.json
  hdf evidence build --from-dir artifacts -o artifacts/q1.hdf-evidence-package.json --require-readable
  hdf evidence info q1.hdf-evidence-package.json
  hdf evidence info q1.hdf-evidence-package.json --verify
  hdf evidence info q1.hdf-evidence-package.json --verify --require-reachable
  hdf evidence info q1.hdf-evidence-package.json --verify --require-checksums
  hdf evidence info q1.hdf-evidence-package.json --verify --require-checksums-match=false
  hdf evidence add-evidence q1.hdf-evidence-package.json --uri logs/q1.ndjson --format ecs --collector elastic-agent
  hdf evidence add-evidence q1.hdf-evidence-package.json --uri logs/q1.ndjson --uri sbom.cdx.json --format ecs --format cyclonedx
  hdf evidence add-evidence q1.hdf-evidence-package.json --uri sbom.cdx.json --infer
  hdf evidence add-evidence q1.hdf-evidence-package.json --file 'reports/*.sarif' --format x-sarif
  hdf evidence add-evidence q1.hdf-evidence-package.json --file 'reports/*.sarif' --file 'tests/*.xml' --format x-sarif --format x-junit
  hdf evidence add-evidence q1.hdf-evidence-package.json --from-dir logs --recursive --format raw-log
  hdf evidence add-reference q1.hdf-evidence-package.json --source-name stix --kind threat-intel --href cti/bundle.json
  hdf evidence add-ref q1.hdf-evidence-package.json --source-name cve --external-id CVE-2021-44228 --rel reference
  hdf evidence update q1.hdf-evidence-package.json --results scans/q4.json -o q4.hdf-evidence-package.json
  hdf evidence update q1.hdf-evidence-package.json --results "scans/*.json" --overwrite
  hdf evidence bundle q1.hdf-evidence-package.json -o portal-q3-evidence.zip
  hdf evidence bundle q1.hdf-evidence-package.json -o portal-q3-evidence.zip --overwrite
  hdf evidence bundle q1.hdf-evidence-package.json -o shared/q3-evidence.zip --output-access inherit
  hdf evidence export q1.hdf-evidence-package.json --format oscal -o oscal/
```

**A package read from stdin needs `-o`.** Passing `-` as the package reads it from stdin, and the commands that write a package (`add-evidence`, `add-reference`, `set` and `update`) then require `-o <file>` and resolve its package-relative references beside that file, because a stdin package has no file to write back to; `update` refuses `--overwrite` with one for the same reason. Of the commands that only read a package, `info --verify` and `bundle` refuse a stdin package that records any package-relative reference, since there is no directory for it to be relative to, and `export` requires an explicit `-o` for one.

**`export` writes one file per document, named for its source.** Each `hdf-results` entry becomes `<name>.oscal-sar.json` and each `hdf-amendments` entry `<name>.oscal-poam.json` in the `-o` directory, where `<name>` is the referenced file's name without its extension — `scans/rhel9-results.json` exports to `rhel9-results.oscal-sar.json`. Every entry used to go to one fixed `oscal-sar.json` or `oscal-poam.json`, so a package with two results documents kept only the last while counting both as exported. Two entries that would share an output name, such as `rhel9/results.json` and `postgres/results.json`, are refused before anything is written, naming both; names are compared case-insensitively, because on a case-insensitive volume `Results.json` and `results.json` are one file. An entry that cannot be read or converted is a warning and the rest still export, and the closing count says how many failed. When the package lists results or amendments and none of them exports, the command exits 1, and when only some export it exits 3, the CLI's code for a partial run; a package with neither is not a failure, and says so.

**`--system` is optional, and a package that records no `systemRef` asserts no system.** The schema requires `name` and `contents` only, and a package without a system reference stands for the documents it lists and nothing more — which is what an assessment of a library, or any other lone component, actually claims: there is no authorization boundary, no categorization and no authorizing official to point at. `build` says so on stderr when the flag is omitted, names the package `evidence-package`, and leaves `systemRef` absent rather than empty, since an empty `uri-reference` would claim a reference to nothing. The completeness check then claims neither full baseline coverage nor component coverage, because both are claims about system components and there is no system document to check against; `hdf evidence update` reports the same thing for a package whose `systemRef` stops resolving. `--from-dir` behaves the same way — a CI artifacts directory for a software package has no system document in it — while a directory holding more than one is still refused. `hdf evidence set --system-ref` records a system later, and `--name` names the package. `info --verify` reads completeness from the plan, never from the system document, so a system-less package verifies normally.

**`build --from-dir` routes every file by its content, and reports what it cannot read.** The scan recurses through the directory and files each document under the `Content_Type` its content detects, never its filename. A file over `--max-size` is never opened, and one the scan has no permission to read cannot be; each is named on stderr as `present but could not be read`, with the `--max-size` remedy when that is the cause, and by default the package is built without it at exit 0, because an artifacts directory routinely holds a capture or log nobody meant to package. Pass `--require-readable` when the tree is meant to be packaged whole: any such skip then fails the build at exit 1, the error names every skipped file with its remedy, and nothing is written. The flag only means something with `--from-dir` and is refused without it, since an explicitly named file that cannot be read already fails the build. A file or directory whose name is not valid UTF-8 is a different case: it is readable, but no reference can record its name, so the scan skips it with a notice saying so whether or not `--require-readable` is set, and naming such a file explicitly fails the build.

**`hdf evidence verify` has been REMOVED; it is now `hdf evidence info --verify`.** A breaking change, and a deliberate one: the two commands read one document and described it, and five separate fixes in this release were places where they described it differently. `info` without the flag stays a single-document read that opens nothing it references, so it reports what the package **records** — an entry recording a checksum, an empty one, or none — and hashes nothing, so it ticks nothing. `--verify` opens every reference and reaches a verdict, and every flag the old command took still works there: `--checksums-only`, `--require-reachable`, `--require-checksums-match`. The old name exits non-zero and names the replacement rather than silently doing nothing, because a removed gate that exits 0 is worse than one that fails.

**Checksums are verified in both arrays, and a mismatch fails.** `info --verify` examines every checksum the package records — in `contents[]` and in `externalEvidence[]` — because a package is only as intact as its weakest recorded claim. It previously examined `contents[]` only, so a wrong `externalEvidence` checksum passed at exit 0 while `hdf evidence bundle` refused the very same package: the command whose job is verification missed what the packaging command caught. For a package whose unverifiable entries are all checksum-bearing, the two commands now report the same number. They still differ when the package records a root `systemRef` or `planRef`: bundle counts those reference fields, and the schema gives neither a `checksum` property, so bundle counts one more than `info --verify` does for each root reference field the package records (`hdf-libs-52n0c.40`). A reachable artifact whose hash disagrees is a **mismatch and fails**; one that could not be read at all is an **error** and also fails, because the package named something this run could not see; and one with no checksum value to check is **skipped and reported**, since `Checksum.value` has no `minLength` and an entry recording nothing is not a claim. `--require-checksums-match=false` reports a mismatch without failing, for a pipeline that must proceed past known drift — the mismatch is still named, still counted in the summary, and stated outright on stderr, because a fail-open switch that also goes quiet is how a package passes for months after an artifact changed. That flag **defaults to true**, unlike `--require-reachable`: a `contents[]` mismatch already failed before the flag existed, so a false default would have loosened that rather than added a valve. It governs an entry that *was* verified and disagreed, which is a different question from one recording no checksum to verify at all. For that one there is **`--require-checksums`**, off by default: it fails when any reference records nothing to verify and **names each one**, because an operator who has to add checksums needs to know which entries rather than a count. The two never fire for the same reason — an entry with no checksum cannot mismatch, and one that mismatches is not unchecksummed — so both can fail at once and the message names only what actually happened. It spans both arrays, like the verification it gates. Neither is a default to reach for: `--require-checksums` is for an assessor who needs every document checksum-governed, as `--require-reachable` is for one who needs the package self-contained. `hdf evidence bundle` deliberately does **not** take it: bundle refuses a proven mismatch, but an entry recording nothing is not a disconfirmation, and refusing to write an archive over an absence would reject a package the schema admits.

**A reference may point outside the package, and is never reinterpreted.** Every reference is resolved against the evidence package's own directory — the package sits at the root of the base directory a CI orchestrator hands from job to job, and documents may be flat beside it or in subdirectories. A reference resolving inside that subtree is read and verified; if a reference whose document would travel resolves there and no file is present, `bundle` treats that as an error rather than a skip, because the package names the artifact as being here — an `externalReferences` href is inert context and is only ever reported. One that does not resolve there at all — an absolute path elsewhere, a parent traversal, or a remote URI — is reported as not reachable here and skipped, on every code path: a planned baseline whose only results document is unreachable counts as NOT covered, so the completeness check never credits a document that was not read. Carrying a copy of every document in the package is expected but not required, so an unreachable reference is a fact about the machine reading the package rather than a defect in the package. `info --verify` and `bundle` resolve references through the same predicate, and neither refuses a package because of a reference's shape. They are not interchangeable verdicts: `info --verify` additionally checks completeness, which `bundle` does not, so a package `bundle` accepts can still fail it — for instance when a planned baseline's only results document is unreachable. Nothing outside the package directory is ever read, and it takes two guards to say that: an out-of-subtree reference is never turned into a path, which is what stops a root-anchored `/x.json` from being re-rooted under the package; and the read boundary refuses a path that leaves the package through a symlink, which the first guard cannot see. Pass `hdf evidence info --verify --require-reachable` to treat an unreachable reference as a failure — an assessor accepting a package as the evidence of record may need it self-contained, but requiring that by default would reject the external references the format supports deliberately.

**Two sibling commands, two arrays.** `add-evidence` writes `externalEvidence[]` — native-format material that IS evidence, such as a log or telemetry corpus, indexed by uri + hash + format. `add-reference` (alias `add-ref`) writes `externalReferences[]` — inert context that overrides nothing, which the schema names as CTI/STIX, BOMs and advisories. The test: if the artifact would support or contradict a finding it is evidence; if it only explains one it is a reference. Neither array is ever fetched over the network.

`add-reference` requires `--source-name` (the system being cited) plus at least one of `--external-id`, `--href`, `--description`, `--content-file` or `--document-file` — one per branch of `External_Reference`'s own `anyOf`, the STIX 2.1 rule: naming a source without identifying anything within it cites nothing. The command reads that rule from the schema rather than restating it, so a branch added there cannot quietly become unauthorable. `--kind` and `--rel` are deliberately open strings, not enums, so any value including `x-` customs is accepted. A local `--href` is hashed at attach time and recorded as an escaped uri-reference; a URL is recorded exactly as typed, query string and fragment included, and left unhashed.

**Embedding an artifact rather than pointing at one.** `--document-file` reads a JSON **object** and stores it verbatim in `document`. It is deliberately **not hashed**: `document` holds a parsed object, which cannot preserve the source file's whitespace, key order or trailing bytes, so a digest of those bytes would not verify against what is stored — pass `--checksum` to record the source artifact's digest as a claim about it. `--content-file` reads a non-empty file's bytes into `content`, the branch for artifacts `document` cannot hold (XML, CSV, NDJSON, text, or bytes that are not text at all); carriage is byte-exact, so those bytes **are** hashed. `--encoding` is derived from the bytes — `utf-8` when they are valid UTF-8, `base64` otherwise — because an embedded copy whose encoding a consumer has to guess is not lossless; `base64` is the only valid override for bytes that are not valid UTF-8, and the vocabulary is read from the schema's own enum. An explicit `--checksum` always wins over either derivation, and when bytes are embedded alongside `--href` it is the **embedded** bytes that are hashed, since those are the copy a consumer can verify. Note the two kinds of path differ: `--href` names an artifact relative to the **package's** own directory, because it is recorded and read by whoever opens the package, while `--content-file` and `--document-file` name a file relative to the **directory the command runs in**, like `--results` or `--system`, because they are inputs consumed here and nothing about them is recorded.

**A `--uri` that exists but cannot be a document is refused; one that is simply not here is recorded with a notice.** A fifo, a socket, a device node or a directory is refused before anything opens it, naming the kind it found, because such a path cannot BE the artifact — and opening a fifo blocks until a writer appears, which once made the command hash whatever that writer sent. An absent path, a dangling symlink, a URL or a path outside the package directory is not refused: those are legitimate references to an artifact kept elsewhere, so they produce a notice and a reference-only entry. On the hashing path a supplied `--checksum` sidesteps the question, since nothing is opened; `--infer` is different, because inferring a format means reading the content, so there a path with nothing to read fails whether or not a checksum was supplied. `hdf evidence add-reference --href` is hashed through the same function and behaves identically whenever the href is the thing being hashed — with `--content-file` the embedded bytes are hashed instead and the href is never opened.

**A supplied `--checksum` states its algorithm, and a bare digest is refused.** `--checksum` takes `<algorithm>:<hex>` — `sha256`, `sha384`, `sha512` or `blake3`, the four `Hash_Algorithm` admits — on both `add-evidence` and `add-reference`. The algorithm cannot be inferred, which is the whole reason it must be stated: a BLAKE3-256 digest is 64 hex characters, exactly like SHA-256, so a length check passes a correct BLAKE3 digest and recording it as SHA-256 makes the package unbundlable — `bundle` hashes the file under the wrong algorithm and reports a mismatch that never happened. So an unprefixed digest is refused rather than assumed, an algorithm outside those four is refused by name, and the digest's length is checked against the algorithm stated. A digest the command **computes** itself — a local `--uri`, a local `--href`, `--content-file` bytes, and every document `hdf evidence build` reads — uses SHA-512. Verification honours whatever algorithm each entry records, so a package authored earlier still verifies.

To attach context to a **results** document's findings instead of to the package, use `hdf enrich <document> <bundle>`, which matches STIX objects by CVE. `enrich` also accepts a system, plan or comparison document, attaching at the root. It refuses an evidence package and points back here, so only one command writes this array on this type.

**`update` accumulates; it does not supersede.** A results document is replaced only when it sits at the same `contents[]` reference — the same slot, a file refreshed in place. A document at any other path is ADDED, even when it covers a baseline the package already covers, because a baseline is a set of requirements that can apply to many components. Nothing is ever removed: the package is meant to hold the scan history, which is what makes a trend over time tellable. Two scans of one baseline are told apart by their own `timestamp` and `components`, both of which are optional in HDF — when they are absent the run says so rather than implying the entries are distinguishable.

Because a package is an attestation, `update` never silently rewrites one: name the package to write with `-o`, or pass `--overwrite` deliberately. `--dry-run` reports what would change and writes nothing. `bundle` takes the same posture toward the archive it writes: an `-o` that already exists is refused, because a previous archive may already have been handed to an assessor, and `--overwrite` replaces it deliberately. The refusal also covers a file that appears at `-o` while the archive is being built: the archive is published with an exclusive rename, or where the filesystem has none a hard link, and both fail rather than replace a name that already exists. A filesystem with neither — exFAT on macOS, or a FUSE filesystem such as an rclone or sshfs mount that implements no hard links — cannot publish without that risk, so `bundle` refuses there unless you write to another directory or pass `--overwrite`. If the archive is published but flushing its directory entry to disk then fails, the error says the archive was written to `-o`. `--overwrite` does not lift the input protections — a path naming the package or a document it records is refused either way, and that specific refusal is what is reported, so the tool never suggests overwriting evidence. Under `--overwrite` a failed run leaves whatever was already at that path untouched rather than deleting a file you may still want, and says so on stderr naming the path — `no archive written` alone would read as "the path is empty".

**`bundle` archives are private by default.** `--output-access private` (the default) creates the archive owner-only (mode 0600) at the moment it is created and, before writing anything, reads the owner and mode back from the open file; if the storage cannot show owner-only — a default SMB mount reads back 0755, and a FAT volume reads back whatever its mount mask allows — the run fails, removes its staged file and leaves `-o` untouched, rather than trust a mode the filesystem did not apply. `--output-access inherit` creates the archive with the directory's normal access instead (mode 0666 under your umask, plus any default ACL), for a directory provisioned for sharing between accounts; with umask 077 it is still private. Neither mode changes permissions after writing, and a failed private check never falls back to `inherit`. On Linux, `private` also reads the file's NFSv4 ACL and refuses one that gives anyone but the owner access to the data, or the right to change the file's ACL or owner — on NFSv4 an entry inherited from the directory can survive a 0600 create. On Windows, where a file mode only sets the read-only attribute, `private` creates the archive with a protected access list whose one entry grants your account full access, so the folder's inherited grants do not reach it, then reads it back before writing; a volume that does not keep access lists (FAT, exFAT) is refused, and `inherit` keeps the folder's inherited grants. On macOS, `private` creates the archive with an empty, non-inheriting ACL, so an entry a shared folder passes to new files does not reach it, then reads the ACL back and refuses any entry; a volume that ignores ownership (most external drives) is refused. On network or shared storage one line notes that the server and its mount options also control who can read the file; it is a note, not a refusal, and it is best-effort by filesystem type (on Linux: NFS, SMB, FUSE, 9p, Ceph, OCFS2, AFS, GFS2 and Lustre; on macOS any non-local volume). On other Unix systems `private` is the 0600 create and the owner-and-mode read-back; ACL inheritance is not checked there. Administrators are outside any file-mode guarantee. A container that runs as root writes a root-owned archive that an upload step running as another user cannot read: run the container as the invoking user (`docker run --user "$(id -u):$(id -g)"`) or pass `--output-access inherit`.

`--uri` is repeatable and stays literal. For local discovery, repeat `--file` with filesystem paths or quoted globs relative to the working directory — each selected file is recorded as a package-relative reference, and a selection outside the package's directory is refused (use `--uri` to reference an external artifact deliberately) — or use `--from-dir` (immediate files, with `--recursive` to include nested directories). Give one `--format` for everything or one per selector group in `--uri`, `--file`, `--from-dir` order, preserving repeat order within each flag. Formats are assigned before expansion, so every file matched by a selector gets its group's format. Omit `--format` and pass `--infer` to accept a format read from the artifact's own content discriminator (CycloneDX `bomFormat`, SPDX 2.x `spdxVersion`) — never from its filename; without `--infer` a missing format is an error naming what it would have inferred.

Discovery excludes the package and output file, and skips hidden entries and hidden subtrees such as `.git/` with a count on stderr (a dotfile named literally by `--file` is selected); a discovered symlink or other non-regular entry is skipped with a notice naming it, while one named by `--file` is refused, and `--no-follow-symlinks` refuses a symlinked file on every selector including `--uri`. Same-format discovery overlaps are deduplicated; literal duplicates, conflicting formats, and already-recorded references are refused. Selected local files are independently hashed with SHA-512, so `--checksum` is unavailable with local selectors. A selection/read/validation failure writes nothing; an empty selection exits 4. See [bulk native report examples](../site/docs/guides/evidence-package-workflow.md#add-native-reports-in-bulk) for mixed formats and recursion.

Example output, from the CLI test package `hdf-cli/cmd/hdf/cmd/testdata/evidence-verify/evidence.json`. Without `--verify` nothing is hashed, so each row says only whether the package records a checksum:

```console
$ hdf evidence info cmd/hdf/cmd/testdata/evidence-verify/evidence.json
Evidence Package: Portal Prod Q1 Evidence
System: system.json

Contents (4):
  hdf-system       system.json  checksum recorded
  hdf-plan         plan.json  checksum recorded
  hdf-results      rhel9-results.json  checksum recorded
  hdf-results      postgres-results.json  checksum recorded
```

### label

Add, remove, or show key=value labels and external IDs on the targets of an HDF document.

```
USAGE
  hdf label <subcommand> <file> [flags]

SUBCOMMANDS
  show     Display labels and external IDs on all targets
  set      Set labels and external IDs on all targets
  remove   Remove labels and external IDs from all targets

FLAGS (set)
      --component-id string     Set componentId (a UUID) on all components
      --generate-component-id   Generate a unique componentId for each component
      --external-id stringArray Set an external ID as scheme=value (repeatable)
      --component-name string   Apply --external-id only to the component with this name
      --system string           hdf-system file (.json, .yml or .yaml) whose labels and externalIds are
                                written onto the results, hdf-results documents only
                                (default: $HDF_SYSTEM_FILE when set)
  -o, --output string           Write to a different file instead of modifying in-place

FLAGS (remove)
      --external-id stringArray Remove an external ID scheme (repeatable)
      --component-name string   Remove --external-id only from the component with this name
  -o, --output string           Write to a different file instead of modifying in-place

EXAMPLES
  hdf label show results.json
  hdf label set results.json system=Portal environment=production -o labeled.json
  hdf label remove results.json system environment -o cleaned.json
  hdf label set results.json --external-id cmdb=CI0012345 --external-id emass=1234
  hdf label set results.json --system system.yml
  hdf label remove results.json --external-id cmdb
```

Labels group and select components; an external ID is a foreign key into another
system (CMDB asset ID, eMASS system ID, cloud resource ID) and is written to
`components[].externalIds`, never to `labels`. `--external-id` merges: a scheme
named on the command line is overwritten and the others are left alone. The value
is carried verbatim and may be any non-empty string. `set` exits non-zero and
writes nothing when the pair is malformed, a scheme is given twice, the document
has no components, or `--component-name` matches none or more than one.
`--component-id` and `--generate-component-id` are refused on a document with no
components for the same reason — there is nothing to stamp, and rewriting the
file while reporting success would claim an id was attached when it was not.
`set` overwrites a label or external ID the document already carries, and warns
of each one whose value it changes; writing the same value is silent.

`set --system <file>` applies an hdf-system file to a results document that
already exists, with the same loader, matching and precedence as
[`convert --system`](#convert-with-a-system-file), so it writes the values `convert --system`
would have. The key=value pairs and `--external-id` are written first and win over
the file's values, and each conflict is warned, naming `key=value` or
`--external-id` as the source that kept its value. A value already in the document,
whether the scanner or an earlier edit wrote it, is "the document's value". `--external-id` with
`--component-name` still goes to the named component only, while the file applies
by the matcher. When `--system` is not given, `$HDF_SYSTEM_FILE` names the file,
as for `convert`; `--system ""` turns it off. With a system file, `set` needs no
other argument. On an hdf-system document the file is not applied, with a warning.

`show` lists the document root's own `labels` and `externalIds`, when it has any,
under `System (root):`, then each component's effective values: its own plus the
root's for every key it does not set, marked `(inherited)`. `show --json` prints
an object, `{"root": {"labels", "externalIds"}, "components": [...]}`, with `root`
omitted when the root has no values; each component names the keys it inherited
in `inheritedLabels` and `inheritedExternalIds`.

Example output:

```console
$ hdf label set results.json system=Portal environment=production -o labeled.json
Labels written to labeled.json

$ hdf label show labeled.json
Component: web01.example.com [host]
  environment = production
  system = Portal

$ hdf label set labeled.json --external-id cmdb=CI0012345
Labels updated in labeled.json

$ hdf label show labeled.json
Component: web01.example.com [host]
  environment = production
  system = Portal
  External IDs:
    cmdb = CI0012345
```

### generate

Generate security templates and skeletons from HDF baselines, results, or XCCDF benchmarks.

```
USAGE
  hdf generate <subcommand> <file> [flags]

SUBCOMMANDS
  inspec-profile   Generate an InSpec profile from an HDF Baseline or XCCDF Benchmark
  threshold        Generate a compliance threshold template from HDF results
  upgrade          Upgrade a baseline with new upstream metadata, preserving customizations (alias: delta)

EXAMPLES
  hdf generate inspec-profile baseline.json my-profile/           # <input> <output-dir>
  hdf generate inspec-profile U_RHEL_9_STIG_xccdf.xml rhel9-stig/  # XCCDF auto-detected
  hdf generate inspec-profile benchmark.xml my-profile/ --id-type group  # key controls on V-...
  hdf generate threshold results.json -o threshold.yml
  hdf generate upgrade profile/ new-stig-xccdf.xml               # <current> <upstream>
```

Example output:

```console
$ hdf generate threshold results.json
compliance:
    min: 100
passed:
    high:
        min: 1
    total:
        min: 1
```

### fetch

Fetch security data from a live API and convert to HDF in a single step. No intermediate files needed.

Every fetch subcommand except `splunk` supports `--format raw` to skip HDF conversion and return the tool's native output. All of them, `splunk` included, support `--output` / `-o` to write to a file instead of stdout.

Every fetch subcommand also accepts `--system <file>` (default
`$HDF_SYSTEM_FILE`), which writes an hdf-system file's labels and external IDs
onto the HDF it produces exactly as [`convert --system`](#convert-with-a-system-file) does.
A bad file fails before the API is called. It is refused with `--format raw`, and
neither `--format raw` nor `--check` reads `$HDF_SYSTEM_FILE`.

For endpoints behind a custom TLS chain, every fetch subcommand accepts `--ca-cert <pem>` (a PEM CA bundle for corporate/custom CAs) and `--insecure` (skip TLS verification — prints a warning; use only against trusted hosts).

Credentials are resolved from environment variables or tool-specific config files. See [Credential Handling](#credential-handling).

#### fetch aws-config

Fetch AWS Config compliance evaluation results and convert to HDF.

Credentials are resolved via the standard AWS credential chain: environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`), shared credentials file (`~/.aws/credentials`), or IAM instance role.

**Rules whose evaluations the Config API will not return are skipped.** AWS marks each rule's evaluations as readable or not through `RuleEvaluationVisibility`; a rule reporting `INTERNAL` (Security Hub standards rules, for example) is skipped with a `WARNING: aws-config: skipped N rule(s) ...` on stderr that names each rule and the service that provisioned it. Fetch those findings through the owning service instead, such as `hdf fetch aws-securityhub`. Rules deployed by a conformance pack are service-linked and read-only, but their evaluations and remediation configurations are readable, so they are fetched like any other rule.

**Remediation surfaces as a `fix` description.** A rule with an attached remediation configuration (SSM Automation document) gains a `fix` description in its HDF requirement describing the remediation. Remediation is looked up in batches; a batch the API refuses is retried one rule at a time, so one rule without a readable remediation never costs the others theirs.

**A Region with nothing readable is an empty export.** `--format raw` writes `{"ConfigRules":[]}`. HDF output refuses it with `no Config rules to convert in <region>`, because a results document needs at least one requirement; the warnings name every rule that was skipped or could not be read. A permission refusal before any rule has read fails the fetch at once, naming `config:GetComplianceDetailsByConfigRule`.

**A rule the API refuses costs that rule.** A rule that vanished between listing and reading, or that this principal may not read, is dropped and named in one warning on stderr, grouped by cause so a reason shared by many rules is given once; a run that still read something exits `0` and writes it, because the exit-code vocabulary has no code for a run that completed with warnings; a run left with nothing readable is the empty export above. A refusal before any rule has read is a principal without `config:GetComplianceDetailsByConfigRule` and fails the run instead, naming that permission. A read the service rejects as invalid is treated the same way: that rule is dropped once another has read, and the run fails if nothing has, because a rejected request is usually rejected for every rule. Throttling and network errors always fail the run.

**Deadline.** With no deadline on the command's context, listing is bounded to five minutes and reading grows with the number of rules listed (three seconds per rule on top of the listing budget), since each rule's evaluations are read in turn.

```
USAGE
  hdf fetch aws-config [output] [flags]

FLAGS
  -r, --region string     (required) AWS region (e.g., us-east-1)
  -p, --profile string    AWS CLI named profile
      --format string     Output format: hdf or raw (default "hdf")
      --no-validate       Skip schema validation of converter output before writing
  -o, --output string     Output file path (default: stdout)

EXAMPLES
  hdf fetch aws-config --region us-east-1 output.json
  hdf fetch aws-config --region us-east-1 --profile my-audit-account output.json
  hdf fetch aws-config --region us-east-1 --format raw | jq '.ConfigRules | length'
  hdf fetch aws-config --region us-east-1 | jq '.baselines[0].requirements | length'
```

#### fetch aws-securityhub

Fetch ASFF findings from AWS Security Hub and convert to HDF via the `asff-to-hdf` converter. Use `--check` to verify credentials without downloading findings.

Credentials are resolved via the same AWS chain as `fetch aws-config` (env vars, `~/.aws/credentials` / `~/.aws/config`, IAM instance role, AssumeRole).

```
USAGE
  hdf fetch aws-securityhub [output] [flags]

FLAGS
  -r, --region string       (required) AWS region (e.g., us-east-1)
  -p, --profile string      AWS CLI named profile
      --format string       Output format: hdf or raw (default "hdf")
      --filter-json string  Path to a JSON file with an ASFF AwsSecurityFindingFilters object
      --no-validate         Skip schema validation of converter output before writing
  -o, --output string       Output file path (default: stdout)
      --check               Verify credentials only; skip findings download

EXAMPLES
  # Fetch all findings in a region
  hdf fetch aws-securityhub --region us-east-1 output.json

  # Use a named AWS CLI profile
  hdf fetch aws-securityhub --region us-east-1 --profile my-audit-account output.json

  # Save raw ASFF JSON instead of HDF
  hdf fetch aws-securityhub --region us-east-1 --format raw asff.json

  # Narrow the pull with a Security Hub filter (see "Filtering findings" below)
  hdf fetch aws-securityhub --region us-east-1 --filter-json failed-only.json output.json

  # Verify credentials only -- exits 0 on success, non-zero on auth failure
  hdf fetch aws-securityhub --region us-east-1 --check
```

##### Filtering findings

By default the fetch pulls every active finding, which on a busy account is a
lot. `--filter-json` narrows it: point it at a file containing a Security Hub
[`AwsSecurityFindingFilters`](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_AwsSecurityFindingFilters.html)
object, which is passed straight to the [`GetFindings`](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindings.html)
API. Each field is an array of matchers; **multiple values on one field OR
together, and different fields AND together**. String matchers take a
[`Comparison`](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_StringFilter.html)
(`EQUALS`, `NOT_EQUALS`, `PREFIX`, `PREFIX_NOT_EQUALS`, `CONTAINS`, `NOT_CONTAINS`)
and **values are case-sensitive**.

Only failed compliance findings (the common "what needs remediation" pull):

```json
{ "ComplianceStatus": [{ "Value": "FAILED", "Comparison": "EQUALS" }] }
```

Only critical and high severity (OR within the field):

```json
{ "SeverityLabel": [
    { "Value": "CRITICAL", "Comparison": "EQUALS" },
    { "Value": "HIGH", "Comparison": "EQUALS" }
] }
```

Active findings that are not resolved (AND across fields):

```json
{ "RecordState":    [{ "Value": "ACTIVE",   "Comparison": "EQUALS" }],
  "WorkflowStatus": [{ "Value": "RESOLVED", "Comparison": "NOT_EQUALS" }] }
```

Findings updated in the last 7 days — the continuous-monitoring incremental pull
(date fields take a `DateRange` in `DAYS` instead of a `Comparison`):

```json
{ "UpdatedAt": [{ "DateRange": { "Unit": "DAYS", "Value": 7 } }] }
```

Combined — failed criticals from the last 30 days:

```json
{ "ComplianceStatus": [{ "Value": "FAILED",   "Comparison": "EQUALS" }],
  "SeverityLabel":    [{ "Value": "CRITICAL", "Comparison": "EQUALS" }],
  "UpdatedAt":        [{ "DateRange": { "Unit": "DAYS", "Value": 30 } }] }
```

The [`AwsSecurityFindingFilters` reference](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_AwsSecurityFindingFilters.html)
lists every filterable field (product, account, standard, resource type, and
more) — `--filter-json` accepts any of them.

#### fetch defectdojo

Fetch findings from a DefectDojo instance and convert to HDF.

Token must be set via the `DEFECTDOJO_API_TOKEN` environment variable.

Findings are grouped into HDF baselines by their underlying scanner (test_type),
and risk-accepted findings carry a full HDF status override (who accepted the
risk, when, why, and when it expires) reconstructed from the finding's inline
risk-acceptance provenance.

```
USAGE
  hdf fetch defectdojo [output] [flags]

FLAGS
  -u, --url string            (required) DefectDojo instance URL
      --product-name string   Filter findings to a product by name
      --engagement string     Filter findings to an engagement by id
      --test string           Filter findings to a single test by id
      --format string         Output format: hdf or raw (default "hdf")
      --check                 Verify credentials only; skip findings download
      --no-validate           Skip schema validation of converter output before writing
  -o, --output string         Output file path (default: stdout)

EXAMPLES
  export DEFECTDOJO_API_TOKEN=<your-token>
  hdf fetch defectdojo --url https://defectdojo.example.com -o output.json
  hdf fetch defectdojo --url https://defectdojo.example.com --product-name "My App" -o output.json
  hdf fetch defectdojo --url https://defectdojo.example.com --check
```

#### fetch gitlab

Fetch a GitLab CI/CD security scan artifact (SAST, DAST, secret detection, etc.) and convert to HDF.

Token is resolved from: `GITLAB_TOKEN` env var, `GLAB_TOKEN` env var, or glab CLI config (`glab auth login`).

The `--scan-type` flag selects the default artifact filename:

| Scan Type | Default Artifact |
|-----------|-----------------|
| `sast` (default) | `gl-sast-report.json` |
| `dast` | `gl-dast-report.json` |
| `secret-detection` | `gl-secret-detection-report.json` |
| `dependency-scanning` | `gl-dependency-scanning-report.json` |
| `container-scanning` | `gl-container-scanning-report.json` |
| `api-fuzzing` | `gl-api-fuzzing-report.json` |

```
USAGE
  hdf fetch gitlab [output] [flags]

FLAGS
  -u, --url string              GitLab instance URL (default "https://gitlab.com")
      --project string          (required) Project ID or namespace/project path
      --ref string              Branch or tag name (default "main")
      --scan-type string        Scan type (default "sast")
      --artifact-path string    Override default artifact filename
      --job string              (required) CI job name that produced the artifact
      --format string           Output format: hdf or raw (default "hdf")
      --max-response-size int   Max response size in bytes (default 10MB, -1 for no limit)
  -o, --output string           Output file path (default: stdout)

EXAMPLES
  hdf fetch gitlab --project my-org/my-project --job semgrep-sast -o output.json
  hdf fetch gitlab --url http://gitlab.local:9090 --project 42 \
    --scan-type dast --ref develop --job dast -o output.json
  hdf fetch gitlab --project my-org/my-project --job secret_detection \
    --scan-type secret-detection --ref master -o secrets.json
  hdf fetch gitlab --project 42 --job semgrep-sast --format raw | jq '.vulnerabilities | length'
```

#### fetch gitlab-vulnerabilities

Fetch a project's GitLab **Vulnerability Report** over GraphQL and convert to HDF. Unlike `fetch gitlab`, which downloads the raw report one CI job wrote, this reads the deduplicated, persisted, triaged view GitLab Ultimate maintains: each finding's state, dismissal reason and statement, who decided and when, and the full state history. Dismissals become attributed, expiring HDF overrides; the scanner's raw result is never rewritten. The mapping and the empty-report semantics are documented in the [GitLab Vulnerability Report guide](https://mitre.github.io/hdf-libs/guides/gitlab-vulnerability-report).

Token is resolved from: `GITLAB_TOKEN` env var, `GLAB_TOKEN` env var, or glab CLI config (`glab auth login`). It needs the `read_api` scope and Developer access to the projects. The Vulnerability Report requires GitLab Ultimate; on Free or Premium the API answers with an empty list, so the command refuses to write a document for a report that was never populated and names the reason instead.

With `--group`, every non-archived project in the group (subgroups included by default) is fetched and one file per project is written to `--out-dir`, named after the project path with `/` replaced by `__`. A project that cannot be fetched is reported on stderr and the command exits non-zero after the others are written.

`--check` runs the probe only and downloads no findings. With `--project` it prints that project's diagnosis. With `--group` it probes every project in the group and prints one line each, under a count of how many have a populated report, how many never did, and how many could not be probed; it needs no `--out-dir`.

```
USAGE
  hdf fetch gitlab-vulnerabilities [output] [flags]

FLAGS
  -u, --url string              GitLab instance URL (default "https://gitlab.com")
      --project string          Project full path (namespace/project)
      --group string            Group full path; fetches every non-archived project in it
      --include-subgroups       With --group, include projects of subgroups (default true)
      --state string            Comma-separated vulnerability states to fetch: DETECTED, CONFIRMED, DISMISSED, RESOLVED (default: all)
      --report-type string      Comma-separated report types to fetch: SAST, DAST, DEPENDENCY_SCANNING, ... (default: all)
      --format string           Output format: hdf (convert to HDF) or raw (fetched envelope) (default "hdf")
  -o, --output string           Output file path with --project (default: stdout)
      --out-dir string          Output directory with --group; one file per project
      --page-size int           Findings requested per GraphQL page (default: 25, sized to GitLab's query complexity cap)
      --max-pages int           Maximum pages per project, group listing or finding history (default: 500)
      --max-response-size int   Maximum response size in bytes per request (default: 25MB, -1 for no limit)
      --no-validate             Skip schema validation of converter output before writing
      --check                   Run the probe only and print the tier and ingestion diagnosis (every project with --group)

EXAMPLES
  hdf fetch gitlab-vulnerabilities --project my-org/my-project -o output.json
  hdf fetch gitlab-vulnerabilities --url https://gitlab.example.com --group my-org --out-dir ./hdf/
  hdf fetch gitlab-vulnerabilities --project my-org/my-project --state DETECTED,CONFIRMED -o open.json
  hdf fetch gitlab-vulnerabilities --project my-org/my-project --state DISMISSED -o dismissed.json
  hdf fetch gitlab-vulnerabilities --project my-org/my-project --check
  hdf fetch gitlab-vulnerabilities --url https://gitlab.example.com --group my-org --check
  hdf fetch gitlab-vulnerabilities --project my-org/my-project --format raw | jq '.vulnerabilities | length'
```

#### fetch sonarqube

Fetch SonarQube project issues and convert to HDF.

Token must be set via the `SONARQUBE_TOKEN` environment variable.

```
USAGE
  hdf fetch sonarqube [output] [flags]

FLAGS
  -u, --url string                (required) SonarQube server URL
      --project-key string        (required) SonarQube project key
      --branch string             Branch name
      --pull-request string       Pull request ID
      --organization string       SonarCloud organization key
      --sonarqube-version string  SonarQube server version (auto-detected if omitted; affects auth method)
      --format string             Output format: hdf or raw (default "hdf")
      --no-validate               Skip schema validation of converter output before writing
  -o, --output string             Output file path (default: stdout)

NOTE
  --branch and --pull-request are mutually exclusive.

EXAMPLES
  export SONARQUBE_TOKEN=squ_abc123
  hdf fetch sonarqube --url https://sonarqube.example.com --project-key my-project -o output.json
  hdf fetch sonarqube --url https://sonarqube.example.com --project-key my-project \
    --branch develop -o output.json
  hdf fetch sonarqube --url https://sonarqube.example.com --project-key my-project \
    --pull-request 42 -o output.json
```

#### fetch splunk

Fetch HDF evaluation events from a Splunk index and reassemble into an HDF results file.

Token must be set via the `SPLUNK_TOKEN` environment variable.

```
USAGE
  hdf fetch splunk [output] [flags]

FLAGS
  -u, --url string       (required) Splunk server URL
  -i, --index string     (required) Splunk index name
  -g, --guid string      (required) Evaluation GUID to fetch
      --no-validate      Skip schema validation of converter output before writing
  -o, --output string    Output file path (default: stdout)

EXAMPLES
  export SPLUNK_TOKEN=your-splunk-token
  hdf fetch splunk --url https://splunk.example.com --index hdf --guid abc123 -o output.json
  hdf fetch splunk --url https://splunk.example.com --index hdf --guid abc123 | jq .
```

### mcp

Run the HDF Model Context Protocol (MCP) server over stdio, so an MCP client (an AI agent or any MCP-aware host) can read, analyze, and author HDF documents through a small typed tool surface instead of shelling out to the CLI. The client launches `hdf mcp` as a subprocess; stdout carries only JSON-RPC frames and must not be shared with any other output, and logs go to stderr.

```
USAGE
  hdf mcp [flags]

FLAGS
      --tools string   tools to advertise: comma-separated names (hdf_open,hdf_query) or a profile (read|all); default all

EXAMPLES
  hdf mcp                               # advertise every tool
  hdf mcp --tools read                  # read/analysis tools only
  hdf mcp --tools hdf_open,hdf_query    # an explicit tool list
  HDF_MCP_ROOT=/data/hdf hdf mcp        # confine file access to one directory
```

`--tools` accepts a comma-separated mix of exact tool names and profile words. The `read` profile is `hdf_open`, `hdf_inspect`, `hdf_query`, `hdf_compliance`, `hdf_aggregate`, `hdf_diff`, and `hdf_validate`; `all` (the default) adds the write tools `hdf_convert`, `hdf_author`, and `hdf_apply_amendment`. Advertising fewer tools shrinks the schema an agent re-sends every turn. An unknown name is a startup error that lists the valid tools and profiles.

Environment variables:

| Variable | Description | Default |
|----------|-------------|---------|
| `HDF_MCP_ROOT` | Path-confinement root; every tool path and write output is resolved under it and anything outside is refused | process working directory |
| `HDF_MCP_ENABLE_WRITES` | Write gate; `1`, `true`, `yes`, or `on` permits writes to disk, anything else leaves the write tools in preview mode | disabled |
| `HDF_MCP_MAX_SIZE` | Per-document input ceiling in bytes, applied before a file is read | 256 MB |
| `HDF_MCP_CACHE_BYTES` | Budget for the parsed-document cache | 256 MB |
| `HDF_MCP_LOG_LEVEL` | Stderr log level: `error`, `warn`, `info`, or `debug` | `info` |
| `HDF_MCP_TOOLS` | Same syntax as `--tools`; the flag takes precedence when both are set | all tools |

`hdf mcp` does not read `$HDF_SYSTEM_FILE`. `hdf_convert` applies a system file
only when the call names one in its `system` parameter, a path under
`HDF_MCP_ROOT`.

The tool contracts, the source and handle model, response budgets, and a worked example are documented in the [HDF MCP Server guide](https://github.com/mitre/hdf-libs/blob/main/site/docs/guides/hdf-mcp.md).

### version

Print version, commit hash, build date, and Go version.

```
USAGE
  hdf version [flags]

EXAMPLES
  hdf version
  hdf version --json
```

## Global Flags

These flags apply to all commands.

| Flag | Short | Default | Description |
|------|-------|---------|-------------|
| `--json` | | `false` | Output in JSON format |
| `--debug` | `-d` | `false` | Enable debug output |
| `--fail-fast` | `-F` | `false` | Abort on first file that fails instead of continuing |
| `--max-size` | | `256` | Maximum input file size in MB |
| `--no-follow-symlinks` | | `false` | Refuse to read symlinked files |
| `--no-headers` | | `false` | Suppress column headers in table output |
| `--schema-dir` | | | Load schemas from a directory instead of the embedded copies |

## Exit codes

One vocabulary for every command, so a pipeline can test the code rather than parse the output.

| Code | Meaning |
|------|---------|
| `0` | Success. In a bulk run, every file succeeded. |
| `1` | Failure. A single-file operation failed; a bulk run where every file failed; a gate (`validate threshold`) where any document failed or could not be evaluated; a command that builds one output from several inputs (`system add-component`, `events fold` and `apply`, `evidence build`) where an input could not be read, in which case nothing is written — for `evidence build --from-dir` that means a named input, while a file the scan could not read is skipped and reported at exit 0 unless `--require-readable` is passed; `query` with no matching requirements. |
| `2` | Usage. The invocation itself was wrong: an unknown flag, a missing required flag, the wrong number of arguments, or a command name that does not exist — at the root (`hdf bogus`) or under a group (`hdf evidence bogus`). A group invoked with no subcommand at all prints its help and exits 0. |
| `3` | Partial. A bulk run where some files succeeded and some failed. The per-file lines and each failure are on stderr; the summary line is on stdout. |
| `4` | Nothing to do. A glob matched no files in a command that expands them (`convert`, `evidence build`, `list`, `query`, `validate`, `validate threshold`), and the message names the pattern; or `evidence build` was given no results files at all. An `amend apply` whose register matched no requirement is not this: it exits 0 unless `--require-match` is passed. |

`--fail-fast` aborts at the first failing file and exits 1, because the files after it were never processed. `diff` is the one command whose successful run can exit non-zero: it exits 1 when the documents differ, as GNU diff does, with or without `--exit-code`, and `--detailed-exitcode` replaces that verdict with codes 10 to 14. Both are documented under [diff](#diff); a diff that cannot read its inputs exits 1, as above, and a usage error such as an unknown flag exits 2 like any other command.

One behaviour to know about: `evidence build` hashes the inputs it is handed without validating their contents, because `hdf validate` is the gate for that, so a results file that is not valid HDF is packaged rather than refused; only a file it cannot read fails the run (under `--from-dir`, only with `--require-readable`).

## Supported Conversions

### To HDF

| Source Format | Aliases | Description |
|--------------|---------|-------------|
| `asff` | | AWS Security Finding Format — Security Hub / AWS-integrated tool findings (JSON) |
| `aws-config` | | AWS Config compliance evaluation results (JSON) |
| `burpsuite` | | PortSwigger BurpSuite web scanner (XML) |
| `checkov` | | Checkov IaC static analysis (JSON) |
| `ckl` | | DISA STIG Viewer checklist (`.ckl` XML) |
| `cklb` | | DISA STIG Viewer 3.x checklist (`.cklb` JSON) |
| `conveyor` | | Conveyor container security (JSON) |
| `csaf-vex` | | CSAF VEX advisory (csaf_vex profile) → HDF Amendments (JSON) |
| `cyclonedx` | | CycloneDX SBOM (JSON) — VEX-bearing BOMs auto-route to cyclonedx-vex |
| `cyclonedx-vex` | | CycloneDX BOM with VEX analysis statements → HDF Amendments (JSON) |
| `dbprotect` | | DbProtect database scanner (XML) |
| `defectdojo` | | DefectDojo findings export via API (JSON) |
| `deptrack` | `dependency-track` | Dependency-Track vulnerability audit (JSON) |
| `fortify` | | Micro Focus Fortify SAST (FVDL XML) |
| `gitlab` | `gitlab-sast`, `gitlab-dast` | GitLab CI/CD security scan reports (JSON); overrides a report carries in `details["hdf"]` are dropped unless `--trust-report-overrides` |
| `gitlab-vulnerabilities` | — | GitLab Vulnerability Report envelope from `hdf fetch gitlab-vulnerabilities` (JSON; triage state preserved) |
| `gosec` | | gosec Go security checker (JSON or SARIF) |
| `grype` | | Anchore Grype vulnerability scan (JSON) |
| `hadolint` | | hadolint Dockerfile linter (JSON or SARIF) |
| `hipcheck` | | MITRE Hipcheck supply-chain risk report (`hc check --format json`) |
| `ionchannel` | | Ion Channel supply chain analysis (JSON) |
| `jfrog-xray` | `xray` | JFrog Xray SCA scan (JSON) |
| `junit` | | JUnit XML test results |
| `kics` | | KICS IaC misconfiguration scan (JSON) |
| `legacyhdf` | `inspec` | Legacy HDF (InSpec exec-json format) to current HDF |
| `msft-defender-cloud` | `defender-cloud` | Microsoft Defender for Cloud (JSON) |
| `msft-defender-devops` | `msdo` | Microsoft Defender for DevOps (SARIF) |
| `msft-defender-endpoint` | `defender-endpoint` | Microsoft Defender for Endpoint (JSON) |
| `msft-secure-score` | | Microsoft Secure Score (JSON) |
| `nessus` | | Tenable Nessus scan results (`.nessus` XML) |
| `netsparker` | `invicti` | Netsparker/Invicti web scanner (XML) |
| `neuvector` | | NeuVector container security (JSON) |
| `nikto` | | Nikto web server scanner (JSON) |
| `openvex` | | OpenVEX statements → HDF Amendments (JSON) |
| `oscal` | | OSCAL document (auto-detect type) |
| `oscal-sar` | `oscal-assessment-results` | OSCAL Assessment Results → HDF Results |
| `oscal-assessment-plan` | `oscal-sap` | OSCAL Assessment Plan → HDF Plan |
| `oscal-catalog` | | OSCAL Catalog → HDF Baseline |
| `oscal-component-definition` | `oscal-component` | OSCAL Component Definition → HDF Baseline |
| `oscal-profile` | | OSCAL Profile → HDF Baseline (requires `--catalog`) |
| `oscal-ssp` | | OSCAL System Security Plan → HDF System |
| `oscal-poam` | | OSCAL Plan of Action and Milestones → HDF Amendments |
| `prisma` | | Prisma Cloud/Twistlock container scan (JSON) |
| `sarif` | | SARIF 2.1.0 (Static Analysis Results Interchange Format) |
| `scoutsuite` | | NCC Group ScoutSuite cloud audit (JSON) |
| `semgrep` | | Semgrep static analysis scan (JSON or SARIF) |
| `snyk` | | Snyk vulnerability scan (JSON) |
| `sonarqube` | | SonarQube issues export (JSON) |
| `spdx-vex` | | SPDX 3.0 security-profile VEX (JSON-LD) → HDF Amendments |
| `splunk` | | Splunk HDF events (JSON) |
| `trivy` | | Trivy scanner — native JSON (vuln/misconfig/secret/license); SARIF, CycloneDX, ASFF, and GitLab output are auto-routed to their converters |
| `trufflehog` | | TruffleHog secret scanner (JSON, NDJSON, or single object) |
| `twistlock` | | Palo Alto Twistlock container scan (JSON) |
| `veracode` | | Veracode SAST/DAST results (XML) |
| `xccdf` | `arf`, `xccdf-benchmark`, `xccdf-results` | XCCDF/ARF benchmark or results (XML) |
| `zap` | | OWASP ZAP web scanner (JSON) |

Auto-detection: `hdf convert <file>` identifies the input format automatically. Use `--from <format>` only when auto-detection fails or you want to force a specific parser.

### From HDF

| Source | Destination | Description |
|--------|-------------|-------------|
| `hdf` | `csv` | Export requirements to CSV spreadsheet |
| `hdf` | `html` | Render a self-contained HTML report (`--report-type executive`, `manager` or `administrator`); several inputs or a directory with `-o <file>` make one combined report |
| `hdf` | `ecs` | Export findings as Elastic Common Schema (ECS 9.4.0) NDJSON events |
| `hdf` | `splunk` | Export findings as Splunk HEC (CIM Vulnerabilities) NDJSON events |
| `hdf` | `ocsf` | Export findings as OCSF v1.8.0 Finding NDJSON (Compliance / Vulnerability Finding) |
| `hdf` | `asff` | Export findings as an AWS Security Finding Format `{"Findings":[...]}` envelope (Security Hub / BatchImportFindings) |
| `hdf` | `xml` | Export requirements to XML |
| `hdf` | `xccdf` | Export to XCCDF results XML |
| `hdf` | `ckl` | Export to DISA STIG Viewer checklist (`.ckl` XML) |
| `hdf` | `cklb` | Export to DISA STIG Viewer 3.x checklist (`.cklb` JSON) |
| `hdf` | `oscal-sar` | Export to OSCAL Assessment Results |
| `hdf` | `sarif` | Export findings as SARIF 2.1.0 |
| `hdf` | `gitlab-sast` | Export failed findings as a GitLab SAST report (`gl-sast-report.json`), validated against GitLab's schema before it is written |
| `hdf` | `gitlab-dependency-scanning` | Write a GitLab Dependency Scanning report (`gl-dependency-scanning-report.json`) back from findings `--from gitlab` read out of one; other findings are counted, not written, because nothing else in HDF names the manifest a package came from |
| `hdf` | `gitlab-container-scanning` | Export failed image-scan package findings as a GitLab Container Scanning report (`gl-container-scanning-report.json`): the image and `osName:osVersion` from the document's `containerImage` component (with several, the one whose `baselineRefs` names the baseline), one finding per affected package with a version; a finding with no image or no one image for its baseline, no operating system, no affected package, or a package with no version is counted, not written |
| `hdf` | `gitlab-codequality` | Export failed findings as a GitLab Code Quality report (`gl-code-quality-report.json`), checked against GitLab's documented field table before it is written |
| `hdf` | `hdf@2` | Export to the legacy Heimdall HDF schema (InSpec exec-json shape; loads in Heimdall2) |
| `hdf-amendments` | `csaf-vex` | Export HDF Amendments as CSAF VEX advisory (partial-fidelity round-trip) |
| `hdf-amendments` | `openvex` | Export HDF Amendments as OpenVEX statements (partial-fidelity round-trip) |
| `hdf-amendments` | `cyclonedx-vex` | Export HDF Amendments as CycloneDX BOM with VEX analysis (partial-fidelity round-trip) |
| `hdf-amendments` | `oscal-poam` | Export to OSCAL Plan of Action and Milestones |

Both `--from` and `--to` accept `format@version` when a format has more than one schema version: `--to hdf@2` writes the legacy Heimdall schema, `--to hdf@3` (the default) writes the modern one, and `--from hdf@2` reads a legacy document back. Note that `hdf@1` is not a distinct schema — for raw InSpec output use `--from inspec`. The GitLab targets take GitLab's report schema version the same way: `--to gitlab-sast@15.2.5`; a bare `--to gitlab-sast` writes 15.0.7, the version every supported GitLab accepts, and 15.1.4 is also offered. `gitlab-codequality` has no schema versions, so `--to gitlab-codequality@<anything>` is refused.

## Credential Handling

The `fetch` commands connect to live APIs. Credentials are **never** accepted as CLI flags to prevent exposure in shell history, process listings, and CI logs.

| Service | Environment Variable | Config File Fallback |
|---------|---------------------|---------------------|
| AWS Config | `AWS_ACCESS_KEY_ID` + `AWS_SECRET_ACCESS_KEY` | `~/.aws/credentials` (via AWS SDK credential chain) |
| DefectDojo | `DEFECTDOJO_API_TOKEN` | None |
| GitLab | `GITLAB_TOKEN` or `GLAB_TOKEN` | glab CLI config (`glab auth login`) |
| SonarQube | `SONARQUBE_TOKEN` | None |
| Splunk | `SPLUNK_TOKEN` | None |

For GitLab, the glab CLI config is read from the platform's standard config directory:

| Platform | Config Path |
|----------|------------|
| Linux | `$XDG_CONFIG_HOME/glab-cli/config.yml` (default: `~/.config/glab-cli/`) |
| macOS | `~/Library/Application Support/glab-cli/config.yml` |
| Windows | `%LOCALAPPDATA%\glab-cli\config.yml` |

Override with the `GLAB_CONFIG_DIR` environment variable on any platform.

## Development

See the [monorepo root README](https://github.com/mitre/hdf-libs/blob/main/README.md) and the [developer guide](../site/docs/contributing/developer-guide.md) for full architecture and contribution guidelines.

### Quick Reference

From the monorepo root:

```bash
pnpm build           # build everything (schema types + hdf binary)
pnpm test            # run all tests (Go + TypeScript)
pnpm lint            # ESLint (TypeScript)
pnpm lint:go         # golangci-lint (hdf-cli, hdf-converters, hdf-utilities)
```

From within `hdf-cli/` directly:

```bash
go build -o hdf ./cmd/hdf       # build the binary
go test ./... -v                 # run all Go tests
pnpm fmt                        # gofmt -s -w .
pnpm vet                        # go vet ./...
pnpm test:coverage              # coverage report (generates coverage.out)
```

### Adding a New Converter

See [Writing a Converter](../site/docs/contributing/writing-a-converter.md) for the full process. In brief:

1. Implement Go converter in `hdf-converters/converters/<name>/go/converter.go`
2. Implement TypeScript converter in `hdf-converters/converters/<name>/typescript/converter.ts`
3. Register the converter in `hdf-converters/registry/convert/converter_<name>.go` with an `init()` that calls the helper for its output type: `registerHDFConverter` (results), `registerHDFBaselineConverter` (baseline), `registerHDFPlanConverter` (plan), or `registerHDFAmendmentsConverter` (amendments)
4. Add the converter's fingerprint blank-import to `hdf-converters/registry/all/all.go` so auto-detection sees it
5. Add tests for all layers, including the CLI integration test at `hdf-cli/cmd/hdf/cmd/converter_<name>_test.go` (the CLI holds no per-converter registration code; `converter_registry.go` only re-exports the shared registry)
6. Source real fixtures from tool output -- never fabricate test data

### Test Fixtures

Command tests (validate, query, list, etc.) load HDF fixtures from `../hdf-schema/test/fixtures/`. Converter tests load format-specific fixtures from `../hdf-converters/converters/{tool}/fixtures/`. Both skip gracefully if the fixture directories are absent.

## License

Apache 2.0 -- Approved for Public Release; Distribution Unlimited. Case Number 18-3678.

Copyright 2024-2026 The MITRE Corporation.
