package xccdf

import (
	"fmt"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// benchmarkRepeatingOneGroup builds a Benchmark whose single Profile selects
// the same group `selects` times, where that group holds `rules` rules. This is
// the shape that made the expansion quadratic: every select re-expanded the
// whole group into one slice and dedup ran only at the end.
func benchmarkRepeatingOneGroup(rules, selects int) *Benchmark {
	group := Group{ID: "xccdf_org.example_group_all"}
	for i := range rules {
		group.Rules = append(group.Rules, Rule{ID: fmt.Sprintf("xccdf_mil.disa.stig_rule_SV-%06dr1017123_rule", i)})
	}
	profile := Profile{ID: "xccdf_org.example_profile_stig"}
	for range selects {
		profile.Selects = append(profile.Selects, ProfileSelect{IDRef: group.ID, Selected: "true"})
	}
	return &Benchmark{Groups: []Group{group}, Profiles: []Profile{profile}}
}

func TestSelectedRequirementIDsDedupesRepeatedGroupSelects(t *testing.T) {
	b := benchmarkRepeatingOneGroup(3, 4)

	ids := selectedRequirementIDs(&b.Profiles[0], buildRuleMap(b), groupsByID(b))

	assert.Equal(t, []string{"SV-000000", "SV-000001", "SV-000002"}, ids,
		"a group selected several times contributes its rules once, in document order")
}

func TestSelectedRequirementIDsDedupesRuleAfterItsGroup(t *testing.T) {
	b := benchmarkRepeatingOneGroup(2, 1)
	b.Profiles[0].Selects = append(b.Profiles[0].Selects,
		ProfileSelect{IDRef: "xccdf_mil.disa.stig_rule_SV-000001r1017123_rule", Selected: "true"})

	ids := selectedRequirementIDs(&b.Profiles[0], buildRuleMap(b), groupsByID(b))

	assert.Equal(t, []string{"SV-000000", "SV-000001"}, ids,
		"a rule named again after its group was selected is not repeated")
}

// TestSelectedRequirementIDsBoundedByDistinctRules is the regression test for
// the quadratic growth. Work must scale with the number of distinct rules, not
// with selects x rules, so a profile naming one group 2,000 times costs about
// what naming it once costs. The bound is two orders of magnitude below the
// pre-fix figure (552 MB for this input), so it cannot fail on allocator noise.
func TestSelectedRequirementIDsBoundedByDistinctRules(t *testing.T) {
	const rules, selects = 2000, 2000
	b := benchmarkRepeatingOneGroup(rules, selects)
	ruleMap, groupMap := buildRuleMap(b), groupsByID(b)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	ids := selectedRequirementIDs(&b.Profiles[0], ruleMap, groupMap)
	runtime.ReadMemStats(&after)

	require.Len(t, ids, rules, "every distinct rule is selected exactly once")
	allocated := after.TotalAlloc - before.TotalAlloc
	assert.Less(t, allocated, uint64(8<<20),
		"expansion allocated %d bytes for %d selects of %d rules; it must scale with distinct rules, not their product",
		allocated, selects, rules)
}
