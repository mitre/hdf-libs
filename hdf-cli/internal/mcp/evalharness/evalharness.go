// Package evalharness replays recorded MCP tool-call transcripts and asserts on
// both the final answer and a per-transcript token budget, and measures the
// tools/list surface against the ADR's token ceilings. A transcript whose
// response token count grows past its budget fails, so token regressions surface
// in test rather than silently consuming context headroom.
//
// Tokenizer pin: the token budget is meaningless without a fixed tokenizer, so
// this harness pins ONE — tiktoken o200k_base (the encoding for current OpenAI
// GPT-4o / o-series models) via github.com/tiktoken-go/tokenizer, which embeds
// its vocab and needs no network. Changing the tokenizer is a deliberate,
// reviewed change: update PinnedEncoding and re-baseline every budget.
package evalharness

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/tiktoken-go/tokenizer"
)

// PinnedEncoding records the pinned tokenizer encoding (name + library version)
// the budgets are measured against — o200k_base, the encoding for current OpenAI
// GPT-4o / o-series models. See the package doc for why the pin matters.
const PinnedEncoding = "o200k_base (github.com/tiktoken-go/tokenizer v0.8.1)"

// tools/list token ceilings from the ADR Verification Strategy, measured on the
// marshalled ListToolsResult with the pinned tokenizer.
const (
	// ToolsListTotalBudget is the target total for the whole tools/list. Raised
	// from 4500 to 5200 when hdf_aggregate (the 10th tool) landed: a full surface
	// of ~5079 wire tokens is the deliberate cost of the cross-document rollup
	// capability. Raised again to 5400 when hdf_query and hdf_compliance gained
	// sources[] (ADR-0016 §7; owner decision 2026-09-17): a multi-source view is
	// a capability, not bloat, and the alternative — cutting description text
	// that was added after measured agent failures — trades accuracy for tokens.
	// The per-tool ceiling below is the real anti-bloat invariant; a deployment
	// that does not need every tool advertises a subset (--tools). Raised to
	// 5460 (owner decision 2026-09-24) when hdf_query gained disposition,
	// poams and rawImpact: the amendments layer was reachable from the CLI and
	// not from the MCP, so an agent could not ask what a user could. Measured
	// 5444 with the descriptions already trimmed twice.
	// Raised to 5580 (owner decision 2026-09-25) with hdf_query's four
	// vulnerability filters; measured 5567. This is the fifth raise and the
	// ratchet has never been examined as a whole — hdf-libs-5cim9 is that audit.
	// Raised to 5600 (owner decision 2026-09-28) for hdf_query's baselineLabel;
	// measured 5599. This one lands BEFORE that audit deliberately: the audit is
	// scoped beyond the threshold epic, and holding a filter out of the MCP
	// meanwhile would leave an agent unable to ask what a CLI user can — the
	// exact divergence the reflective guard exists to catch, and which caught
	// this. The cost is 19 tokens and the wording is already at its floor
	// (trimming the description twice measured 988 either way).
	// Raised to 5630 (owner decision 2026-09-29) when hdf_query's disposition
	// description had to say a governing POA&M counts too; measured 5617.
	// Raised to 5700 (owner decision 2026-09-29) for hdf_query's poamType;
	// measured 5669.
	// Raised to 5800 (owner decision 2026-10-05) for the twelve advertised enum
	// arrays; measured 5778. An enum costs tokens here and saves a rejected call
	// plus a retry, which no budget in this file counts.
	// Raised to 5720 (owner decision 2026-10-11) for hdf_apply_amendment's
	// requireMatch; measured 5710 after two shortenings of its description.
	// Raised to 5850 on merging those two branches: each raise was measured
	// against a surface without the other, and carrying both measures 5807 —
	// over either ceiling. Needs the owner's confirmation like the two above.
	// Raised to 5710 (owner decision 2026-10-11) so hdf_validate's content field
	// can say that inline content does not resolve an evidence package's
	// references: hdf-libs-52n0c.32 made it stop resolving them against the MCP
	// root, and the published schema said nothing about it, which is false by
	// omission to a client that reads only the schema.
	// Confirmed by the owner 2026-10-20 on merging the branches above: each ceiling
	// had been measured without the other's surface, and carrying all three measures
	// 5833, so 5850 holds with 17 tokens of headroom — thinner than any single raise
	// intended. hdf-libs-5cim9, the audit this block has named as due since the 5580
	// raise, should settle the value and the ordinal scheme rather than each raise
	// re-deriving them.
	// Raised to 5900 (owner decision 2026-12-15) for hdf_convert's systemId,
	// uuidIssuer and uuidV4, the CLI's id flags; measured 5899 with each
	// description cut to a few words.
	ToolsListTotalBudget = 5900
	// ToolsListPerToolBudget is the ceiling for any single tool's schema. No tool
	// may exceed it regardless of how many tools exist — the invariant that keeps
	// any one schema from bloating (hdf_aggregate measured 589). Raised from 600
	// to 720 with sources[]: hdf_query (596) and hdf_compliance (590) sat at the
	// ceiling before any field was added, so the two multi-source tools could
	// not take one without it; the headroom is for them, not for prose. Raised
	// to 740 (owner decision 2026-09-17, hdf-libs-pud7x) so hdf_query's
	// description can SAY that sources[] combines several documents — a
	// benchmark smoke showed a 20B model never discovering it from the
	// parameter hint alone, so the sentence is capability, not prose; measured
	// 738 with the naming aside kept. Raised to 840 (owner decision 2026-09-24)
	// for hdf_query's three amendments-layer filters. The cost is structural —
	// roughly 95 tokens for three properties, not prose: trimming took it from
	// 848 to 833 and no further, and the only remaining lever was dropping the
	// disposition enum from its description, which would cost a guess-and-be-
	// refused round trip and make it the one closed vocabulary not listed the
	// way status and severity are. Measured 833.
	// Raised to 970 (owner decision 2026-09-25) for hdf_query's cvss, epss, kev
	// and cwe; measured 956. hdf_query is now roughly a fifth of the whole
	// listing, which is the specific thing hdf-libs-5cim9 exists to weigh.
	// Raised to 990 (owner decision 2026-09-28) for baselineLabel; measured 988.
	// Raised to 1020 (owner decision 2026-09-29): the disposition description named
	// only the override and was FALSE once a governing POA&M began resolving, so
	// this raise buys correctness rather than surface. Trimmed twice before raising
	// (22 tokens down to 17); measured 1006. hdf_query is now about a fifth of the
	// listing and this is its fourth raise — hdf-libs-5cim9 should run before a fifth.
	// Raised to 1080 (owner decision 2026-09-29) for poamType; measured 1058.
	// hdf_query is now roughly a fifth of the listing and this is its fifth raise
	// — the audit in hdf-libs-5cim9 was named as the thing to do before a fifth,
	// and it has not run. Say so rather than let the ratchet look routine.
	// Raised to 1120 (owner decision 2026-10-05) when the closed vocabularies became
	// real enum arrays: status, severity, verbosity and fields now advertise their
	// members as data instead of prose an agent has to parse. Measured 1102.
	ToolsListPerToolBudget = 1120
	// ToolsListHardFail is the absolute ceiling; exceeding it is always a failure.
	ToolsListHardFail = 6500
	// ReadProfileBudget locks in the tool-subsetting reduction: the read profile
	// (open/inspect/query/compliance/aggregate/diff/validate — the surface an
	// analysis agent carries) must stay materially below the full surface. WIRE
	// format (what MeasureToolsList tokenizes): ~3403 tokens with the cross-document
	// aggregate tool included, against the full ~5079. Raised from 2900 to 3500 when
	// hdf_aggregate joined the read profile, and to 3700 with sources[] on the two
	// read tools that carry it. This ceiling only needs to catch the read surface
	// creeping back toward full; the wire measurement is a faithful proxy. Raised
	// to 3760 (owner decision 2026-09-24) with hdf_query's amendments filters;
	// measured 3744. The read profile still sits far below the full surface,
	// which is what this ceiling exists to protect.
	// Raised to 3880 (owner decision 2026-09-25) with the vulnerability filters;
	// measured 3867. Raised to 3900 (owner decision 2026-09-28) with
	// baselineLabel; measured 3899. Raised to 3930 (owner decision 2026-09-29) when
	// hdf_query's disposition description had to say that a governing POA&M counts
	// too — the old wording named only the override and was false after that change;
	// measured 3917. The description was trimmed twice before raising, which
	// recovered 5 of the 22 tokens. This is the eighth raise and the ratchet has
	// still never been examined as a whole; hdf-libs-5cim9 is that audit.
	// Raised to 4000 (owner decision 2026-09-29) for hdf_query's poamType, which
	// recovers the POA&M kind that disposition flattens to "poam"; measured 3969.
	// Unlike the raise above, trimming did NOT help — three wordings measured
	// 3969/3971/3972, so the cheapest was the clearest and the cost is the field
	// itself, not its prose. Ninth raise; hdf-libs-5cim9 should run before a tenth.
	// Raised to 4100 (owner decision 2026-10-05) for the advertised enum arrays on
	// the read tools; measured 4072.
	// Raised to 4010 (owner decision 2026-10-11) so hdf_validate's content field
	// can say that inline content does not resolve an evidence package's
	// references — hdf_validate is in this profile, so the correctness fix in
	// hdf-libs-52n0c.32 lands here too. Measured 4007, against 3987 before.
	// Confirmed by the owner 2026-10-20 with ToolsListTotalBudget above. Carrying both
	// raises measures 4098 against this 4100 — TWO tokens of headroom, so the next
	// description edit of any read tool will breach it. The thinnest margin in this
	// file, and the reason 5cim9 is worth running before the next raise.
	ReadProfileBudget = 4100
)

var (
	codecOnce sync.Once
	codec     tokenizer.Codec
	errCodec  error
)

func getCodec() (tokenizer.Codec, error) {
	codecOnce.Do(func() {
		codec, errCodec = tokenizer.Get(tokenizer.O200kBase)
	})
	return codec, errCodec
}

// compactForWire strips insignificant JSON whitespace so the ceiling is measured
// against the compact form the model actually receives over the JSON-RPC wire,
// not the indentation the golden file carries for human readability. Non-JSON
// input is returned unchanged (the synthetic ceiling fixtures are already
// compact), so counting still proceeds.
func compactForWire(s string) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, []byte(s)); err != nil {
		return s
	}
	return buf.String()
}

// CountTokens returns the number of tokens in s under the pinned tokenizer. It
// delegates through tokenCount, a seam tests swap to exercise the error
// propagation in Replay/MeasureToolsList (the embedded tokenizer itself cannot
// fail in practice).
func CountTokens(s string) (int, error) { return tokenCount(s) }

// tokenCount is the swappable token-counting seam; defaults to the real encoder.
var tokenCount = defaultTokenCount

func defaultTokenCount(s string) (int, error) {
	c, err := getCodec()
	if err != nil {
		return 0, fmt.Errorf("loading pinned tokenizer: %w", err)
	}
	ids, _, err := c.Encode(s)
	if err != nil {
		return 0, fmt.Errorf("tokenizing: %w", err)
	}
	return len(ids), nil
}

// Transcript is a recorded tool-call sequence: the request frames a client
// sent, the responses the real server returned, a per-transcript token budget
// measured over the responses, and an assertion on the final answer.
type Transcript struct {
	Name        string
	Requests    []string
	Responses   []string
	TokenBudget int
	// Assert validates the final answer of the transcript (the recorded
	// responses). It returns an error describing any mismatch.
	Assert func(responses []string) error
}

// Result is the outcome of replaying a transcript.
type Result struct {
	Name        string
	TotalTokens int
	Budget      int
	OverBudget  bool
	Overage     int
	AnswerErr   error
	Pass        bool
}

// Replay measures the transcript's recorded responses against its token budget
// and runs its final-answer assertion. It does not itself drive a server — the
// responses ARE the recording of a real run. The tools/list golden test
// re-drives the live server to keep the recorded surface honest.
func Replay(tr Transcript) (Result, error) {
	total, err := CountTokens(strings.Join(tr.Responses, "\n"))
	if err != nil {
		return Result{}, err
	}
	res := Result{
		Name:        tr.Name,
		TotalTokens: total,
		Budget:      tr.TokenBudget,
		OverBudget:  total > tr.TokenBudget,
	}
	if res.OverBudget {
		res.Overage = total - tr.TokenBudget
	}
	if tr.Assert != nil {
		res.AnswerErr = tr.Assert(tr.Responses)
	}
	res.Pass = !res.OverBudget && res.AnswerErr == nil
	return res, nil
}

// ToolTokens is a single tool's measured token cost within tools/list.
type ToolTokens struct {
	Name   string
	Tokens int
}

// ToolsListMeasurement is the token accounting for a tools/list result.
type ToolsListMeasurement struct {
	TotalTokens int
	PerTool     []ToolTokens
	// Violations lists every ceiling breach in human-readable form; empty means
	// the surface is within budget.
	Violations []string
}

// MeasureToolsList tokenizes a marshalled ListToolsResult and checks it against
// the ADR ceilings: total ≤ ToolsListTotalBudget, each tool ≤
// ToolsListPerToolBudget, and a hard failure past ToolsListHardFail. Per-tool
// attribution tokenizes each tool's own JSON object from the marshalled array.
func MeasureToolsList(resultJSON string, perToolJSON map[string]string) (ToolsListMeasurement, error) {
	total, err := CountTokens(compactForWire(resultJSON))
	if err != nil {
		return ToolsListMeasurement{}, err
	}
	m := ToolsListMeasurement{TotalTokens: total}

	for name, toolJSON := range perToolJSON {
		tk, err := CountTokens(compactForWire(toolJSON))
		if err != nil {
			return ToolsListMeasurement{}, err
		}
		m.PerTool = append(m.PerTool, ToolTokens{Name: name, Tokens: tk})
		if tk > ToolsListPerToolBudget {
			m.Violations = append(m.Violations,
				fmt.Sprintf("tool %q is %d tokens, over the per-tool ceiling of %d", name, tk, ToolsListPerToolBudget))
		}
	}

	if total > ToolsListHardFail {
		m.Violations = append(m.Violations,
			fmt.Sprintf("tools/list is %d tokens, past the HARD-FAIL ceiling of %d", total, ToolsListHardFail))
	} else if total > ToolsListTotalBudget {
		m.Violations = append(m.Violations,
			fmt.Sprintf("tools/list is %d tokens, over the total budget of %d", total, ToolsListTotalBudget))
	}
	return m, nil
}
