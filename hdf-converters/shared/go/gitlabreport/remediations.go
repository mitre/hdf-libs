package gitlabreport

import "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/exportmap"

// fixKeys are what a carried remediation's fixes[] may name a written finding by
// (ADR-0027 §5): its id, or exactly the legacy cve key in its own GitLab record.
type fixKeys struct {
	ids, cves map[string]bool
}

func newFixKeys() fixKeys {
	return fixKeys{ids: map[string]bool{}, cves: map[string]bool{}}
}

// add records the findings written for req; only a report of the document's own
// type restores remediations, so only its findings are recorded.
func (k fixKeys) add(req map[string]interface{}, found []interface{}, t target) {
	if !t.ownRecords || len(found) == 0 {
		return
	}
	for _, f := range found {
		vuln, _ := exportmap.AsMap(f)
		k.ids[exportmap.GetStr(vuln, "id")] = true
	}
	k.cves[exportmap.GetStr(originVulnerability(req, t.kind), "cve")] = true
}

// names reports whether fix names a written finding; an empty key names none.
func (k fixKeys) names(fix map[string]interface{}) bool {
	id, cve := exportmap.GetStr(fix, "id"), exportmap.GetStr(fix, "cve")
	return (id != "" && k.ids[id]) || (cve != "" && k.cves[cve])
}

// restoredRemediations are the remediations gitlab-to-hdf carried, as carried and
// in order, whose fixes[] name a written finding, and whether to write them: in
// a report of the document's own type that carried the array, an empty one too.
// None is ever derived from HDF, which holds no diff.
func restoredRemediations(doc map[string]interface{}, keys fixKeys, ownRecords bool) ([]interface{}, bool) {
	carried, ok := exportmap.AsSlice(carriedBlock(doc)["remediations"])
	if !ok || !ownRecords {
		return nil, false
	}
	out := []interface{}{}
	for _, raw := range carried {
		rem, _ := exportmap.AsMap(raw)
		fixes, _ := exportmap.AsSlice(rem["fixes"])
		for _, f := range fixes {
			fix, _ := exportmap.AsMap(f)
			if keys.names(fix) {
				out = append(out, raw)
				break
			}
		}
	}
	return out, true
}
