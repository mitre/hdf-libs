# Well-Known Label Keys Reference

Labels are optional `Record<string, string>` metadata on **components** and **baselines** in HDF. They enable flexible grouping, filtering, and system-level organization without imposing a fixed hierarchy.

For full design rationale, see [hdf-document-ecosystem.md](../architecture/hdf-document-ecosystem.md), section "Labels -- Flexible Grouping Without Hierarchy."

## What Labels Are

Every component in `hdf-results` and every baseline can carry a `labels` object -- a flat map of string keys to string values:

```json
{
  "type": "host",
  "name": "web-server-01",
  "labels": {
    "system": "Enterprise Portal Production",
    "component": "WebTier",
    "environment": "production",
    "region": "us-gov-west-1",
    "team": "platform-eng"
  }
}
```

Labels are defined in `Base_Component` within `primitives/component.schema.json` and in `Baseline_Metadata` within `primitives/common.schema.json`. The schema accepts any string keys and string values -- it does not enforce specific keys.

## Well-Known Keys

Five keys have conventional meaning across the HDF ecosystem. Tools, converters, and Heimdall recognize these keys and use them for grouping and display.

### `system`

The authorization boundary or ATO system this component belongs to.

- **Expected values:** System name matching an hdf-system document's `name` field.
- **Example:** `"ACME-WebPortal"`, `"Enterprise Portal Production"`
- **Used by:** Heimdall system view, `hdf diff --group-by labels.system`

### `component`

The logical component within a system boundary (maps to hdf-system `Component.name`).

- **Expected values:** Component names from the hdf-system document.
- **Example:** `"WebTier"`, `"DatabaseTier"`, `"APIGateway"`
- **Used by:** `hdf diff --group-by labels.component`, system-level compliance aggregation

### `environment`

The deployment environment.

- **Expected values:** `"production"`, `"staging"`, `"development"`, `"test"`
- **Example:** `"production"`
- **Used by:** Cross-environment comparison (`hdf diff dev-results.json prod-results.json`)

### `region`

Geographic or cloud region where the component resides.

- **Expected values:** Cloud region identifiers or geographic labels.
- **Example:** `"us-east-1"`, `"us-gov-west-1"`, `"eu-west-1"`
- **Used by:** Regional compliance dashboards, `hdf diff --group-by labels.region`

### `team`

The team responsible for the component.

- **Expected values:** Team names from your organization.
- **Example:** `"platform-engineering"`, `"security-ops"`
- **Used by:** Ownership-based filtering and reporting

## Merge Provenance Keys

The engine's `Merge` combines several scanners' results documents into one multi-baseline **view**, one baseline per input baseline — the view the MCP read tools build in memory when given `sources[]`. It is never written to a file. Because `tool` and `generator` are document-root fields, the view cannot say per baseline which scanner produced it — so the merge writes three baseline labels. They are written on **baselines only**; existing labels such as `component` are preserved.

### `tool`

The source scanner, lower-cased and trimmed: the input document's root `tool.name`, else its `generator.name`, else `doc<N>` by input position. The same value prefixes the merged baseline's name (`<tool>/<original name>`).

- **Expected values:** `"grype"`, `"owasp zap"`, `"gosec"`, `"hdf-merge"` (a re-merged view)
- **Used by:** `hdf_compliance groupBy=tool`, `hdf_query baseline: '<tool>/*'` over `sources[]`

### `toolVersion`

The input document's root `tool.version`. Omitted when the source carries none; a stale `toolVersion` from a previous merge is removed rather than kept, since it would describe the wrong tool.

- **Expected values:** the scanner's own version string, e.g. `"0.79.3"`, `"2.7.0"`

### `sourceDocument`

The name the input was recorded under — its path or handle, or the caller's label — so a baseline can be traced back to the document it came from. The input's full root provenance (`tool`, `generator`, `timestamp`, `runner`) is kept verbatim at the view's root under `extensions.passthrough["hdf-merge"].sources[]`.

- **Expected values:** `"grype.hdf.json"`

## Target Selectors in hdf-system

A component in an hdf-system document can carry a `targetSelector`: an object of `labels.<key>` pairs naming the labels a results component must carry to belong to it. Every pair must match (AND logic):

```json
{
  "name": "WebTier",
  "type": "application",
  "targetSelector": { "labels.component": "WebTier" },
  "baselineRefs": ["RHEL9-STIG", "DISA-Container-STIG"]
}
```

`Target_Selector` is defined in `primitives/system.schema.json` as an object with `additionalProperties: { type: "string" }`. `hdf system create` writes a results component's labels into it in this form, so `{"component": "WebTier"}` becomes `{"labels.component": "WebTier"}`.

### What resolves a selector

A selector is evaluated when a system file is applied to results: `hdf convert --system`, every `hdf fetch` command's `--system`, `hdf label set --system` and the MCP `hdf_convert` tool's `system` parameter (see [Labels and External IDs from a System File](#labels-and-external-ids-from-a-system-file)). Each results component is matched to one system component by the first of these rules that gives exactly one:

1. the same `componentId`;
2. the system component's `targetSelector`, every `labels.<key>` pair equal to the results component's label for that key;
3. the system's only component, when it has exactly one.

The selector is matched against the results component's labels as they stand before the system file is applied: the converter's labels, `--labels` and, for `label set`, the key=value pairs. An empty selector gives no match through rule 2. The same matcher is exported for programs as `MatchComponent` (Go) and `matchComponent` (TypeScript) in `hdf-engine`.

### What does not

- **A key of any other form.** A bare key such as `component`, which `hdf system create` wrote before it used the `labels.<key>` form, makes the selector rule match nothing for that system component, and the key is named in a warning. Existing files are not rewritten; edit the keys to the `labels.<key>` form or create the file again. The other rules still apply: a system with exactly one component matches every results component through rule 3, whatever its selector holds, an empty or malformed one included.
- **`hdf diff --system`.** The system-aware diff groups requirements into system components by `baselineRefs`, not by selector. A diff of two system documents compares `targetSelector` as a value, for drift.
- **Plan assessments.** `hdf plan create` copies a component's selector onto its assessment, and `oscal-to-hdf` writes an OSCAL plan's assessment subjects into one as `subject-type` and `include-<type>` keys. Nothing evaluates an assessment's `targetSelector`.

## How Converters Populate Labels

A small number of converters automatically extract labels from source tool metadata during conversion:

| Converter | Labels populated | Source of data |
|---|---|---|
| `aws-config` | `labels.account`, `labels.region`, `labels.provider` | AWS resource ARN |
| `oscal-sar` | Populates `planRef` (not labels directly) | OSCAL `import-ap` href |
| engine `Merge` (the MCP's `sources[]` view, in memory) | `labels.tool`, `labels.toolVersion`, `labels.sourceDocument` on every baseline | Each input document's root `tool` / `generator` and its name (see [Merge Provenance Keys](#merge-provenance-keys)) |

Most converters produce results without labels. Labels can be added after conversion using the CLI.

## Applying Labels via CLI

### During conversion

The `--labels` flag on `hdf convert` applies labels to all components in the output:

```bash
hdf convert --from nessus scan.nessus -o results.json \
  --labels system=Portal,environment=production,region=us-east-1
```

`--labels` and `--component-id` are applied before the version step, so `--to hdf@2` output carries them too, in `passthrough.hdf_components`. A `--labels` value that replaces a different value the converter wrote is named in a warning:

```text
Warning: results component "https://registry.hub.docker.com/mitre/heimdall:latest": label "registry" takes the --labels value "registry.example.gov" over the scanner's "https://registry.hub.docker.com"
```

### After conversion

Use `hdf label set` to add or update labels on an existing file:

```bash
# Add labels (modifies file in-place)
hdf label set results.json system=Portal component=WebTier environment=production

# Write to a new file instead
hdf label set results.json system=Portal -o labeled-results.json
```

Use `hdf label show` to inspect labels:

```bash
hdf label show results.json
# Component: web-server-01 [host]
#   component = WebTier
#   environment = production
#   system = Portal
```

Use `hdf label remove` to delete label keys:

```bash
hdf label remove results.json team region
```

## External IDs Are Not Labels

An identifier owned by another system — a CMDB asset ID, an eMASS system ID, a cloud resource ID — belongs in `components[].externalIds`, not in `labels`. The two do different jobs:

- A label is grouping and selection metadata. `hdf system create` copies a component's labels into its `targetSelector` as `labels.<key>` pairs, so an asset ID stored as a label becomes part of the selector.
- Label keys share one namespace with the well-known keys above. `externalIds` is keyed by scheme, so the owner of each identifier is explicit and cannot collide with a grouping key.
- `componentId` is the document family's own identity and must be an RFC 4122 UUID. Most external identifiers are not, and `--component-id` rejects them.

Write external IDs with `--external-id scheme=value` on `hdf label set`:

```bash
# One scheme, on every component
hdf label set results.json --external-id cmdb=CI0012345

# Several schemes in one invocation
hdf label set results.json --external-id cmdb=CI0012345 --external-id emass=1234

# A multi-component document: one component at a time
hdf label set results.json --external-id cmdb=CI0012345 --component-name web-server-01

# Remove a scheme
hdf label remove results.json --external-id cmdb
```

The flag merges: a scheme named on the command line is overwritten, with a warning when its value differs (see [Precedence](#precedence)), and schemes not named are left as they are. The value is carried verbatim and may be any non-empty string. Well-known schemes are `aws`, `azure`, `cmdb`, `emass` and `cve`; custom schemes are allowed.

`hdf label set` exits non-zero and writes nothing when a pair has no `=`, the scheme or value is empty, the same scheme is given twice, the document has no components, or `--component-name` matches no component or more than one (a name is not identity, so a document may repeat it). `--component-name` applies to `--external-id` only; labels and `--component-id` are always written to every component, so the command rejects combining them with it.

`hdf label show` lists external IDs under each component's labels:

```bash
hdf label show results.json
# Component: web-server-01 [host]
#   environment = production
#   External IDs:
#     cmdb = CI0012345
```

## Root Labels and External IDs

A results or system document can also carry `labels` and `externalIds` at its root, for the system as a whole. A root value applies to every component of the document, and a component's own value for the same key wins. The root values are resolved when the document is read, never copied into the components, so results with no components still carry them. A [system file](#labels-and-external-ids-from-a-system-file) writes them.

`hdf label show` lists the root's own values first, under `System (root):`, then each component's effective values, marking the ones that came from the root:

```bash
hdf label show results.json
# System (root):
#   environment = production
#   system = Portal-Prod
#   External IDs:
#     emass = 1234
#
# Component: web-server-01 [host]
#   environment = staging
#   system = Portal-Prod (inherited)
#   External IDs:
#     cmdb = CI0012345
#     emass = 1234 (inherited)
```

`--json` prints an object. `root` holds the root's `labels` and `externalIds` and is omitted when the root has none. `components` is an array of each component's effective `labels` and `externalIds`, every component carrying both objects; `inheritedLabels` and `inheritedExternalIds` name, sorted, the keys that came from the root, and are omitted when nothing was inherited. `components` is `null` when the document has no `components` key.

```json
{
  "root": {
    "labels": { "environment": "production", "system": "Portal-Prod" },
    "externalIds": { "emass": "1234" }
  },
  "components": [
    {
      "name": "web-server-01",
      "type": "host",
      "labels": { "environment": "staging", "system": "Portal-Prod" },
      "externalIds": { "cmdb": "CI0012345", "emass": "1234" },
      "inheritedLabels": ["system"],
      "inheritedExternalIds": ["emass"]
    }
  ]
}
```

## Labels and External IDs from a System File

A pipeline that keeps an hdf-system document in its repository can have every results document it writes carry the system's labels and external IDs (an eMASS system ID, a CMDB item, a cloud account) instead of setting them in each job. The system file supplies them at two levels: its root `labels` and `externalIds`, for the system as a whole, and each component's own `labels` and `externalIds`.

```yaml
name: Enterprise Portal Production
identifier: SYS-2024-00142
identifierScheme: https://emass.mil
authorizationStatus: authorized
categorizationLevel: moderate
labels:
  system: Portal-Prod
  environment: production
externalIds:
  aws: 012345670123
  emass: 1234
components:
  - name: WebTier
    type: application
    baselineRefs: [RHEL9-STIG]
```

```bash
hdf convert --from semgrep semgrep.json --system system.yml -o results.json
hdf label show results.json
# System (root):
#   environment = production
#   system = Portal-Prod
#   External IDs:
#     aws = 012345670123
#     emass = 1234
#
# No components found.
```

semgrep writes no components, so only the root values apply; they are written to the results root, where `hdf label show` reads them.

### Reading the file

`--system <file>` reads the document from `.json`, `.yml` or `.yaml`, chosen by the extension, and validates it against the hdf-system schema. A file that cannot be read, has another extension or is not a valid hdf-system document stops the command before anything is written, with an error naming the file:

```text
Error: --system: notsys.json: not a valid hdf-system document: components is required
Error: --system: system.txt: unsupported hdf-system file extension (want .json, .yml or .yaml)
Error: $HDF_SYSTEM_FILE: open missing.yml: no such file or directory
```

### YAML keeps the text you wrote

In YAML, every string field keeps its source text. An unquoted `aws: 012345670123` stays the string `"012345670123"`, `emass: 1234` becomes `"1234"`, `1e3` stays `"1e3"` and `0x1F` stays `"0x1F"`, because the hdf-system schema types those fields as strings. This matters: a YAML library that decodes the file without the schema reads `012345670123` as the octal number 1402433619, so an AWS account ID with a leading zero would silently become a different value. Quoting is never needed for a string field, and quoting does no harm.

The loader converts each value by the type the schema gives its field:

- **A string field** keeps the scalar's source text, whatever it looks like.
- **A field the schema leaves untyped** (`inputOverrides[].value`, a component's undeclared keys, `extensions.passthrough`, the open objects inside a BOM) reads a plain scalar the way JSON reads the same token unquoted: `true`, `false`, `null` and JSON numbers keep that type, with their digits kept (`1e3` stays `1e3`), and everything else is a string, so `012345670123`, `0x1F` and `yes` are strings. A quoted or block scalar is always a string.
- **A field that is a string or null** (a cloud component's `provider`, a BOM's `license`) is null for a plain `null`, `~` or empty value; every other plain scalar, `Null` and `NULL` included, is a string.

A YAML file that could mean something its JSON twin cannot is refused. The error, after `Error: --system: `, names the file and the line:

| Refused | Error |
|---|---|
| an anchor or alias | `bad-alias.yml:3: YAML anchors are not allowed (&a)` |
| a merge key | `bad-merge.yml:4: YAML merge keys (<<) are not allowed` |
| an explicit tag | `bad-tag.yml:4: YAML tags are not allowed (!!str)` |
| a duplicate key | `bad-dup.yml:2: duplicate key "name"` |
| a non-string map key | `bad-key.yml:4: key "1" is not a string (YAML reads it as !!int); quote it` |
| a second document | `bad-two.yml: invalid YAML: a system file holds one document` |

A JSON system file with a duplicate key is refused too (`bad-dup.json:1: duplicate key "name"`). A YAML file and its JSON twin give byte-identical results.

### What is written where

- The system's root `labels` and `externalIds` go to the results root, even when the results have no components. They are not copied into the components; [root values](#root-labels-and-external-ids) apply to every component when the document is read.
- Each results component is matched to one system component, by `componentId`, then `targetSelector`, then as the system's only component (see [What resolves a selector](#what-resolves-a-selector)). A matched component gets that system component's `labels` and `externalIds`. A component that matches none, or more than one, gets only the root values, with a warning:

```text
Warning: results component "AWS Account 123456789012": matches no system component, so only the system's root values apply
```

- A conversion whose output is another HDF document type, such as the amendments a VEX converter writes, is left as it is, with a warning, so `$HDF_SYSTEM_FILE` can be set for every job:

```text
Warning: the system file was not applied: document is not an hdf-results document
```

- `--system` is refused for a non-HDF target, and `$HDF_SYSTEM_FILE` is not read for one: `Error: --system applies to --to hdf only, not --to csv`.

### Precedence

The system file only adds values. It never replaces or removes one the document already carries.

- **At a component**, a value the caller set wins, then the value already in the converted document (the one the scanner reported, or an earlier edit wrote), then the system file. The caller's values are `--labels` on `hdf convert`, the key=value pairs and `--external-id` on `hdf label set`, and the `labels` parameter on the MCP `hdf_convert` tool.
- **At the root**, the document's own value wins over the system file's.
- **Order.** `--labels` is applied first, then `--component-id`, then the system file, so the matcher sees the labels and the `componentId` the flags set.

Each conflict keeps the winning value and is named in a warning, which calls a value already in the document "the document's value":

```text
Warning: results component "https://registry.hub.docker.com/mitre/heimdall:latest": label "team" keeps the --labels value "security" over the system file's "platform"
Warning: results component "https://registry.hub.docker.com/mitre/heimdall:latest": label "registry" keeps the document's value "https://registry.hub.docker.com" over the system file's "registry.example.gov"
Warning: results root: label "system" keeps the document's value "Heimdall-Staging" over the system file's "Heimdall-Prod"
```

On `hdf label set` the warning names `key=value` or `--external-id` as the source that kept its value. `label set` itself overwrites a label or external ID the document already carries, and warns of each one whose value it changes; writing the same value is silent:

```text
Warning: results component "https://registry.hub.docker.com/mitre/heimdall:latest": label "registry" replaces "https://registry.hub.docker.com" with "registry.example.gov"
Warning: results component "https://registry.hub.docker.com/mitre/heimdall:latest": external ID "cmdb" replaces "CI0099871" with "CI0000002"
```

On an hdf-system document the subject is `system component "<name>"`.

### Where it is available

| Command | How the file is named | Notes |
|---|---|---|
| `hdf convert` | `--system <file>`, else `$HDF_SYSTEM_FILE` | `--to hdf` only. `--system ""` turns off a file the environment names |
| `hdf fetch <source>` | `--system <file>`, else `$HDF_SYSTEM_FILE` | Every fetch command. A bad file fails before the API is called. `--format raw` refuses `--system` (`Error: --system applies to --format hdf only, not --format raw`), and neither `--format raw` nor `--check` reads `$HDF_SYSTEM_FILE` |
| `hdf label set` | `--system <file>`, else `$HDF_SYSTEM_FILE` | For a results document that already exists. Needs no other argument. On an hdf-system document the file is not applied, with a warning |
| MCP `hdf_convert` | the `system` parameter | A `.json`, `.yml` or `.yaml` path under `HDF_MCP_ROOT`; the server never reads `$HDF_SYSTEM_FILE`. Precedence warnings come back in the response's `notice`, naming the `labels` parameter |

`$HDF_SYSTEM_FILE` is read only when `--system` is not given, as `$CI_PROJECT_DIR` is for `--project-root`, so a shared CI include can turn the file on for every job:

```bash
export HDF_SYSTEM_FILE=system.yml
hdf convert --from semgrep semgrep.json -o semgrep.hdf.json
hdf convert --from gosec gosec.json -o gosec.hdf.json
```

### HDF v2 output

HDF v2 has no field for the root values, so `--to hdf@2` carries them in a reserved `passthrough.hdf_root`, beside the components in `passthrough.hdf_components`. Converting the v2 document back to v3 restores them to the root:

```bash
hdf convert --from semgrep semgrep.json --system system.yml --to hdf@2 -o results.v2.json
jq '.passthrough' results.v2.json
# {
#   "hdf_components": [],
#   "hdf_root": {
#     "externalIds": { "aws": "012345670123", "emass": "1234" },
#     "labels": { "environment": "production", "system": "Portal-Prod" }
#   }
# }
hdf convert --from hdf@2 results.v2.json --to hdf -o results.json
```

semgrep writes no components, so `hdf_components` is an empty list, and the document converted back has no `components` key, as the original had none; its root `labels` and `externalIds` are the original's.

A v3 document whose own `extensions.passthrough` already holds `hdf_root` is refused by the down-pin rather than losing it: `extensions.passthrough.hdf_root is reserved for the root round-trip carrier (labels, externalIds, systemRef); the input already has one, and downgrading to HDF v2 would lose it`.

## Guidelines for Custom Labels

Custom labels beyond the five well-known keys are supported. Follow these conventions:

1. **Use lowercase keys.** Prefer `datacenter` over `DataCenter`.
2. **Use hyphens for multi-word keys.** Prefer `cost-center` over `costCenter` or `cost_center`.
3. **Avoid collisions with well-known keys.** Do not redefine `system`, `component`, `environment`, `region`, or `team` with non-standard semantics.
4. **Namespace vendor-specific labels.** If adding tool-specific labels, prefix with the tool name: `nessus-policy`, `prisma-rule-set`.
5. **Keep values short and categorical.** Labels are for grouping, not for storing arbitrary data. Use the `extensions.passthrough` object for unstructured metadata.

## Example: Full Pipeline with Label Flow

This example shows labels flowing from scan through conversion, labeling, and system matching.

### 1. Convert a Nessus scan

```bash
hdf convert --from nessus scan.nessus -o results.json \
  --labels system="Enterprise Portal",environment=production,region=us-gov-west-1
```

The `--labels` flag applies the supplied labels to every component in the output.

### 2. Add component label

```bash
hdf label set results.json component=WebTier
```

### 3. Inspect labels

```bash
hdf label show results.json
# Component: 10.0.1.50 [host]
#   component = WebTier
#   environment = production
#   region = us-gov-west-1
#   system = Enterprise Portal
```

### 4. Apply the system file

Given an hdf-system document `portal-prod.hdf-system.json` with:

```json
{
  "name": "Enterprise Portal",
  "externalIds": { "emass": "1234" },
  "components": [
    {
      "name": "WebTier",
      "type": "application",
      "targetSelector": { "labels.component": "WebTier" },
      "externalIds": { "cmdb": "CI0012345" },
      "baselineRefs": ["RHEL9-STIG"]
    }
  ]
}
```

```bash
hdf label set results.json --system portal-prod.hdf-system.json
```

The results component carries `labels.component = "WebTier"` from step 2, so the WebTier selector matches it and the component gains `externalIds.cmdb`. The system's `emass` ID goes to the results root, and `hdf label show` lists it on the component as inherited. Passing `--system` to `hdf convert` in step 1 instead would also give the component `externalIds.cmdb`, but not through the selector: step 1's `--labels` set no `component` label, so the selector does not match, and the component matches through rule 3 because this system has only one component. With a second system component it would match neither and get only the root values, with a warning. To match by selector during conversion, set the label there: `--labels component=WebTier`.

### 5. Compare by system component

```bash
hdf diff --system portal-prod.hdf-system.json feb-scan.json mar-scan.json
```

The system-aware diff produces per-component compliance percentages by grouping requirements under each system component's `baselineRefs`, here the requirements of the `RHEL9-STIG` baseline under WebTier. It does not evaluate `targetSelector`.
