package cmd

import "strings"

// Trivy records the image config digest, which scans key an image on, only under
// these names: CycloneDX and SPDX have no field of their own for it.
const (
	trivyImageIDProperty   = "aquasecurity:trivy:ImageID"
	trivyImageIDAnnotation = "ImageID: "
)

// sbomSubject is the element an SBOM describes: CycloneDX metadata.component, or
// the one package an SPDX document DESCRIBES. nil when there is not exactly one.
func sbomSubject(doc map[string]any, format string) map[string]any {
	if format == bomFormatCycloneDX {
		meta, _ := doc["metadata"].(map[string]any)
		subject, _ := meta["component"].(map[string]any)
		return subject
	}
	ids := spdxDescribedIDs(doc)
	if len(ids) != 1 {
		return nil
	}
	packages, _ := doc["packages"].([]any)
	for _, p := range packages {
		if pkg, ok := p.(map[string]any); ok && pkg["SPDXID"] == ids[0] {
			return pkg
		}
	}
	return nil
}

// spdxDescribedIDs reads SPDX 2.3 DESCRIBES relationships from the document,
// and the older documentDescribes list.
func spdxDescribedIDs(doc map[string]any) []string {
	seen := map[string]bool{}
	var ids []string
	add := func(id any) {
		if s, ok := id.(string); ok && s != "" && !seen[s] {
			seen[s] = true
			ids = append(ids, s)
		}
	}
	docID, _ := doc["SPDXID"].(string)
	rels, _ := doc["relationships"].([]any)
	for _, r := range rels {
		rel, _ := r.(map[string]any)
		if rel["relationshipType"] == "DESCRIBES" && rel["spdxElementId"] == docID {
			add(rel["relatedSpdxElement"])
		}
	}
	described, _ := doc["documentDescribes"].([]any)
	for _, id := range described {
		add(id)
	}
	return ids
}

// liftContainerIdentity copies an image SBOM's identity onto its component: the
// image id Trivy records and the subject's purl, the fallback key without it.
func liftContainerIdentity(comp, subject map[string]any, format string) {
	var imageID, purl string
	if format == bomFormatCycloneDX {
		imageID = cycloneDXProperty(subject, trivyImageIDProperty)
		purl, _ = subject["purl"].(string)
	} else {
		imageID = spdxAnnotation(subject, trivyImageIDAnnotation)
		purl = spdxPURL(subject)
	}
	if imageID != "" {
		comp["imageId"] = imageID
	}
	if purl != "" {
		comp["externalIds"] = map[string]any{"purl": purl}
	}
}

func cycloneDXProperty(subject map[string]any, name string) string {
	props, _ := subject["properties"].([]any)
	for _, p := range props {
		if prop, ok := p.(map[string]any); ok && prop["name"] == name {
			v, _ := prop["value"].(string)
			return v
		}
	}
	return ""
}

func spdxAnnotation(pkg map[string]any, prefix string) string {
	notes, _ := pkg["annotations"].([]any)
	for _, n := range notes {
		note, _ := n.(map[string]any)
		if comment, _ := note["comment"].(string); strings.HasPrefix(comment, prefix) {
			return strings.TrimPrefix(comment, prefix)
		}
	}
	return ""
}

func spdxPURL(pkg map[string]any) string {
	refs, _ := pkg["externalRefs"].([]any)
	for _, r := range refs {
		ref, _ := r.(map[string]any)
		if ref["referenceType"] == "purl" {
			v, _ := ref["referenceLocator"].(string)
			return v
		}
	}
	return ""
}
