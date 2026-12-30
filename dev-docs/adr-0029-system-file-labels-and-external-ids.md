# ADR-0029: Applying a system file's labels and external IDs to results

- **Status:** Accepted (the owner ruled on the open points, 2026-12-29)
- **Date:** 2026-12-29
- **Issue:** GitHub #734. Builds on #694 (epic `hdf-libs-qq5ol`) and #563.

## Context

### Why this matters

Teams attach results to a system, an authorization boundary and an ATO package through `labels` and `externalIds` (an eMASS system id, a CMDB item). They set these per CI job, by hand, so the values drift or go missing. Most of these pipelines run in GitLab or GitHub, where a file kept in the repository is the natural place for them. One hdf-system file should supply them for every results document a pipeline writes.

### What exists today (main at 3afda599, read from source)

- **Schema.** `hdf-system` has root `labels` (`hdf-system.schema.json:92`) and no root `externalIds`. `hdf-results` has `systemRef` and `planRef` at the root (`hdf-results.schema.json:76-84`) but neither `labels` nor `externalIds`. Components carry both, as string-to-string maps (`primitives/component.schema.json:52-65`). No map in the schemas constrains its keys (`propertyNames` appears nowhere).
- **Results with nowhere to hold them.** Every golden for semgrep (5), gosec (2), checkov (2), kics (3), sarif (18) and ionchannel (2) has no `components` key at all.
- **`hdf convert --labels`** merges pairs into each `components[].labels` through `hdfdoc.ApplyLabels` (`hdf-cli/internal/hdfdoc/hdfdoc.go:29`). It runs after the version step (`convert.go:496-501`), and `ApplyLabels` returns a document with no top-level `components` unchanged (`hdfdoc.go:38-40`). So on `--to hdf@2`, whose components live in `passthrough.hdf_components`, the flag silently does nothing. There is no `--external-id` on `convert`, and `hdf fetch` has neither flag.
- **`hdf label set/remove/show`** touch only `components[].labels`, `externalIds` and `componentId` (`label.go`, `labels.go`). Nothing shows a value as inherited, and nothing reads a system's root `labels`.
- **No file is read during conversion.** Nothing in `convert`, `fetch` or the MCP `hdf_convert` tool reads an hdf-system document, on main or on #698.
- **YAML.** The CLI decodes YAML only for threshold specs, through a strict loader (`hdf-cli/internal/threshold/threshold.go:65`), with `gopkg.in/yaml.v3` v3.0.1. No HDF document is read from YAML.
- **targetSelector.** `hdf system create` copies a component's labels into `targetSelector` with bare keys (`system_create.go:640-647`), where the schema documents `labels.<key>` (`primitives/system.schema.json:66`). Nothing in Go or TypeScript evaluates a selector. Card `hdf-libs-y2an7.39` recorded on 2026-12-26 that the emitted form changes to `labels.<key>` and that resolution is deferred, "a feature with a design question behind it".
- **v3 → v2 down-pin.** Go `hdfversion.convertV3ToV2` (`hdf_version.go:138`) and TS `downgradeToLegacyHdf` (`legacyhdf-to-hdf/typescript/converter.ts:980`) carry `components[]` in the reserved `passthrough.hdf_components` and flatten `extensions.passthrough` beside it; the up-pin restores both. `systemRef` and `planRef` are not carried, and the lossy list does not name them. An input whose own passthrough holds `hdf_components` has that key stripped with a warning (`hdf_version.go:178-192`).
- **Environment defaults** are wired by hand, the flag winning only when set: `--project-root` falls back to `$CI_PROJECT_DIR` (`convert.go:205-207`).

### Measured: YAML numbers are not strings

Decoded with yaml.v3 v3.0.1 (2026-12-29), the same file gives:

| Value as written | Into `map[string]string` | Into `interface{}` |
|---|---|---|
| `012345670123` | `012345670123` | `1402433619` |
| `1e3` | `1e3` | `1000` |
| `1234` | `1234` | `1234` (an int) |
| `true` | `true` | `true` (a bool) |

yaml.v3 parses an unquoted integer with `strconv.ParseInt(plain, 0, 64)` (`resolve.go:192`), and base 0 reads a leading `0` as octal, the YAML 1.1 rule the library keeps "for compatibility" (`resolve.go:233-236`). `int("012345670123", 8)` is 1402433619. An AWS account id with a leading zero, written unquoted, would become a different number if the loader decoded generically and re-encoded to JSON.

## Decisions

### Decision 1: schema

- `hdf-system` gains an optional root `externalIds`.
- `hdf-results` gains optional root `externalIds` and `labels`.
- All three are string-to-string maps, the same shape as the component fields, with `examples` and a `$comment` as the repository's schema convention asks. Additive: every existing document stays valid.

### Decision 2: inheritance is resolved on read

- A root value applies to every component of the same document. A component value wins for the same key.
- Values are stored where they were authored. Root values are never copied into components, so a system's CMDB id cannot be mistaken for an asset's.
- One shared helper, in Go and TypeScript, returns a component's effective labels and external IDs and says which came from the root. Both languages assert one shared case file.
- `hdf label show` prints the effective values and marks the inherited ones.

### Decision 3: one system-file loader, shared with #694 card 3

- `--system <file>` reads an hdf-system document from `.json`, `.yml` or `.yaml`, chosen by extension, and validates it against the hdf-system schema. A file that is not a valid hdf-system document is an error naming the file.
- This ADR's work builds the loader first. `hdf-libs-qq5ol.1` (#694 card 3) then adds `systemRef` and `systemChecksum` on the same flag, so neither waits on the other.
- The loader is Go only: only the CLI and the MCP server read files. The TypeScript libraries take documents, not paths.

### Decision 4: YAML keeps every string field's source text

- The loader decodes YAML into a node tree and converts each scalar by the type the hdf-system schema gives that field. A string field keeps the scalar's source text, so an unquoted `012345670123` stays `012345670123` and `1e3` stays `1e3`.
- A duplicate key, an anchor or alias, a merge key (`<<`) and a non-string map key are refused, so a YAML file cannot mean something its JSON twin does not.
- The result is validated as the equivalent JSON document. Equivalent JSON and YAML files give byte-identical results.

**Amendment (2026-12-29).** The schema leaves some scalars without a single type, which this decision did not cover. The owner ruled on them while the loader was built:

- **Untyped positions** (`inputOverrides[].value`, a component's undeclared keys, `extensions.passthrough`, the open objects inside a BOM): a plain scalar means what the same token means unquoted in JSON. `true`, `false`, `null` and tokens of the JSON number grammar keep that type, with the source digits kept (`1e3` stays `1e3`). Everything else stays a string, so `012345670123`, `0x1F` and `yes` are strings. A quoted or block scalar is always a string.
- **String-or-null positions** (a cloud component's `provider`, a BOM's `license`): a plain `null`, `~` or empty value is null. Every other plain scalar, `Null` and `NULL` included, keeps its text as a string.
- **Also refused**, because each would let a YAML file mean something its JSON twin cannot: an explicit tag (`!!str`, a custom tag, or a tag on a key), a second YAML document, a duplicate key in a JSON file, and a schema position that admits both a string and a number or boolean. hdf-system has no position of the last kind today, and a test on the bundled schema fails if one appears.

### Decision 5: matching a results component to a system component

In this order, stopping at the first that gives exactly one:

1. the same `componentId`;
2. the system component's `targetSelector`, read as `labels.<key>` pairs (the form `hdf-libs-y2an7.39` chose). Every pair must equal the results component's label for that key (AND). A selector with any other key form, such as a bare key or OSCAL's `subject-type`, matches nothing and is named in a warning;
3. the only system component, when the system has exactly one.

No match, or more than one: only the root values apply, with a warning naming the results component. The selector is matched against the results component's labels before the system file is applied: the scanner's labels and those from `--labels`.

### Decision 6: what is written, and precedence

- The system's root `labels` and `externalIds` go to the results root, even when the results have no components.
- A matched system component's `labels` and `externalIds` go to the results component.
- At the component, a value from `--labels` wins, then the value the scanner reported, then the system file. A conflicting value is kept by that order and named in a warning.
- The system file is applied before the version step. `--labels` and `--component-id` move before it too, which fixes `--to hdf@2` dropping them.
- With no system file, output is byte-identical to today's.

### Decision 7: where it is available

- `hdf convert`, every `hdf fetch` command and the MCP `hdf_convert` tool (a `system` parameter);
- `hdf label set --system <file>` for documents that already exist;
- `$HDF_SYSTEM_FILE` as the default when `--system` is not given, wired as `--project-root` is, so a shared CI include can turn it on for every job.

**Amendment (2026-12-30).** Decisions 6 and 7 left some cases unstated. The owner ruled on them while the file was applied on convert, fetch and MCP (`hdf-libs-xhl89.6`) and on `hdf label set` (`hdf-libs-xhl89.7`):

1. **Results root.** A root value the document already carries beats the file's, with a warning (`results root: label "<k>" keeps the document's value "<v>" over the system file's "<w>"`).
2. **Other HDF output.** A conversion that writes another HDF document type, such as amendments or a baseline, is left as it is, with a warning, because `$HDF_SYSTEM_FILE` may be set for every job.
3. **Non-HDF targets.** A non-HDF `--to` target refuses `--system` and does not read `$HDF_SYSTEM_FILE`.
4. **fetch.** `--format raw` refuses `--system`; neither `--format raw` nor `--check` reads `$HDF_SYSTEM_FILE`; a bad file fails before any API call.
5. **Turning it off.** `--system ""` disables a file `$HDF_SYSTEM_FILE` names, as a given `--project-root` wins over `$CI_PROJECT_DIR` even when empty.
6. **Order.** `--labels` is applied first, then `--component-id`, then the file, so the matcher sees the labels and `componentId` the flags set.
7. **MCP.** `hdf_convert` takes a `system` parameter, never reads `$HDF_SYSTEM_FILE`, and confines the path under `HDF_MCP_ROOT`.
8. **MCP wording.** MCP precedence warnings name the parameter as `labels`, not `--labels`.

For `hdf label set --system`:

- `label set` reads `$HDF_SYSTEM_FILE` when `--system` is not given, as `convert` and `fetch` do.
- `--external-id` beats the file, as the key=value pairs do, with a warning naming `--external-id` (or `key=value`) as the source that kept its value.
- `--component-name` is allowed with a file: `--external-id` goes to the named component only, while the file applies by the matcher.
- Replacing a different existing value warns: `results component "<name>": label "<k>" replaces "<old>" with "<new>"`, with `system component` on an hdf-system document. Writing the same value is silent.
- A value already in the document, whether a scanner or an earlier edit wrote it, is reported as "the document's value", not the scanner's.
- The system file only adds. It never replaces or removes a value.

**Clarification (2026-12-30).** Decision 5's "matches nothing" applies to the selector rule only. A selector with a bare or other non-`labels.<key>` key, or an empty selector, gives no match through rule 2, but rule 3 still applies: a system with exactly one component matches every results component, whatever that component's selector holds.

### Decision 8: the v2 down-pin carries the root

- A reserved `passthrough.hdf_root` holds the root `externalIds`, `labels` and `systemRef`, and the up-pin restores them. Go and TypeScript carry it alike.
- Every other passthrough key is left exactly as it is.
- An input that already has its own `extensions.passthrough.hdf_root` is an error, not a stripped key. This differs on purpose from `hdf_components`, which is stripped with a warning: a root carrier that silently dropped a document's own key would lose data the user put there.

## Alternatives considered

- **Copy root values into every component.** Simple to read, but a system's CMDB id would sit on each asset as if it were the asset's own, and results with no components would still lose them. Rejected.
- **Only a flag (`--external-id` on convert).** Keeps today's per-job typing, which is the drift this ADR exists to stop. Rejected as the mechanism; `--labels` stays as an override.
- **Wait for #694 card 3.** It waits behind #698 and the URI validator card, and #734 needs only the loader. Rejected in favour of building the loader first.
- **Require quotes in YAML.** It never guesses, but `emass: 1234` unquoted would fail, against the issue's acceptance criteria. Rejected.
- **Decode YAML generically.** Measured above: it changes values. Rejected.
- **Skip targetSelector.** Matching would then work only by `componentId` or a single component, which most multi-component systems cannot use. Rejected.
- **Do nothing.** Values keep drifting per job, and semgrep, gosec, checkov, kics, sarif and ionchannel results keep having nowhere to hold them. Rejected.

## Consequences

- Results gain two optional root fields. A reader that ignores them is unaffected.
- `--labels` and `--component-id` now work on `--to hdf@2` output. That is a behaviour change, recorded in the CHANGELOG.
- `targetSelector` gains its first resolver. The guides that `hdf-libs-y2an7.39` corrected to say nothing resolves a selector are updated to say what does.
- The emitter change `hdf-libs-y2an7.39` recorded (`hdf system create` writing `labels.<key>`) is not on any branch today. Until it lands, a system file written by `hdf system create` carries bare keys, which this resolver does not match, with a warning. Hand-written and corrected files match.
  **Note (2026-12-30).** The emitter change landed with `hdf-libs-xhl89.9`: `hdf system create` now writes `targetSelector` keys as `labels.<key>`, and a test matches the selector it writes from a real golden against that golden's own component. A file written before the change keeps its bare keys, which still match nothing, with a warning, until it is edited or created again.
- `oscal-to-hdf` writes selectors in OSCAL's own vocabulary (`converter_sap.go:224`). They never match, by Decision 5, and are warned.
  **Note (2026-12-30).** Those selectors are written onto plan assessments (`converter_sap.go:121`), not system components. Nothing evaluates an assessment's `targetSelector`, so they are neither matched nor warned.

## Implementation plan

Every phase inherits CLAUDE.md's rules: TDD with the failing test first, Go and TypeScript in parity through shared case files, zero lint, coverage above 90%, real fixtures only, and no time-bomb dates.

1. **Schema (sp:3).** Decision 1, with examples, then `pnpm build` in hdf-schema.
2. **Effective-values helper (sp:5).** Decision 2 in Go and TS with a shared case file; `hdf label show` marks inherited values.
3. **System-file loader (sp:5).** Decisions 3 and 4, Go, with the YAML exactness cases from the table above.
4. **Component matcher (sp:5).** Decision 5 in Go and TS with a shared case file.
5. **Down-pin carrier (sp:5).** Decision 8 in Go and TS, with round-trip fixtures.
6. **Apply on convert, fetch and MCP (sp:8).** Decisions 6 and 7, including moving `--labels` and `--component-id` before the version step and `$HDF_SYSTEM_FILE`.
7. **`hdf label set --system` (sp:3).** Decision 7 for existing documents.
8. **Docs, CHANGELOG and live test (sp:2).** The label guide, the CLI reference and a live run: semgrep output with a YAML system file, then `--to hdf@2` and back.
