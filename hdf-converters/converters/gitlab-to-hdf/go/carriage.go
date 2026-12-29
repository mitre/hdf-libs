package gitlab_to_hdf

import (
	_ "embed"
	"encoding/json"
	"log"
	"path"
	"strings"

	shared "github.com/mitre/hdf-libs/hdf-converters/v3/shared/go"
	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	hdfutil "github.com/mitre/hdf-libs/hdf-utilities/go/v3"
	hdfvalidators "github.com/mitre/hdf-libs/hdf-validators/go/v3"
)

// What ADR-0027 §5 carries so a GitLab report survives a trip through HDF and
// back: the package as affectedPackages, the report's scan, dependency_files and
// remediations in extensions.passthrough.gitlab, and a requirement
// hdf-to-gitlab-* carried in details["hdf"].

// The table sits beside this package because go:embed cannot reach a parent
// directory; typescript/converter.ts imports the same file.
//
//go:embed ecosystems.json
var ecosystemsJSON []byte

var ecosystems = func() struct {
	PackageManagers map[string]hdf.Ecosystem `json:"packageManagers"`
	Manifests       map[string]hdf.Ecosystem `json:"manifests"`
} {
	var t struct {
		PackageManagers map[string]hdf.Ecosystem `json:"packageManagers"`
		Manifests       map[string]hdf.Ecosystem `json:"manifests"`
	}
	if err := json.Unmarshal(ecosystemsJSON, &t); err != nil {
		panic("gitlab-to-hdf: ecosystems.json: " + err.Error())
	}
	return t
}()

// reportCarriage is what one report carries beyond its vulnerabilities.
type reportCarriage struct {
	scan            interface{}
	dependencyFiles interface{}
	remediations    interface{}
	// packageManagers maps a dependency file's path to its package manager.
	packageManagers map[string]string
}

func readCarriage(input []byte) reportCarriage {
	var top struct {
		Scan            interface{} `json:"scan"`
		DependencyFiles interface{} `json:"dependency_files"`
		Remediations    interface{} `json:"remediations"`
	}
	_ = json.Unmarshal(input, &top) // the input already decoded as a report
	c := reportCarriage{
		scan: top.Scan, dependencyFiles: top.DependencyFiles, remediations: top.Remediations,
		packageManagers: map[string]string{},
	}
	files, _ := top.DependencyFiles.([]interface{})
	for _, raw := range files {
		f, _ := raw.(map[string]interface{})
		p, _ := f["path"].(string)
		pm, _ := f["package_manager"].(string)
		if p != "" && pm != "" {
			c.packageManagers[p] = pm
		}
	}
	return c
}

// passthrough is extensions.passthrough.gitlab, or nil when the report carried
// none of a scan, dependency_files and remediations.
func (c reportCarriage) passthrough() *hdf.Extensions {
	block := map[string]interface{}{}
	for key, value := range map[string]interface{}{
		"scan": c.scan, "dependency_files": c.dependencyFiles, "remediations": c.remediations,
	} {
		if value != nil {
			block[key] = value
		}
	}
	if len(block) == 0 {
		return nil
	}
	return &hdf.Extensions{Passthrough: map[string]interface{}{"gitlab": block}}
}

// affectedPackages names the package a Dependency Scanning finding is about, when
// its ecosystem can be named without guessing.
func (c reportCarriage) affectedPackages(loc *GitLabLocation) []hdf.AffectedPackage {
	if loc == nil || loc.Dependency == nil || loc.Dependency.Package == nil {
		return nil
	}
	name, version := loc.Dependency.Package.Name, loc.Dependency.Version
	if name == "" || version == "" {
		return nil
	}
	eco, ok := ecosystems.PackageManagers[c.packageManagers[loc.File]]
	if !ok {
		eco, ok = ecosystems.Manifests[path.Base(loc.File)]
	}
	if !ok {
		return nil
	}
	return []hdf.AffectedPackage{{Name: &name, Version: &version, Ecosystem: &eco}}
}

// carriedDetails is details["hdf"] as hdf-to-gitlab-* writes it.
type carriedDetails struct {
	HDF *struct {
		Type  string `json:"type"`
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"hdf"`
}

// carriedRequirement is the requirement a vulnerability carries in
// details["hdf"], with its canonical text, when it is valid HDF. A report is
// untrusted input, so anything else is ignored with a warning.
func carriedRequirement(vuln GitLabVulnerability) (*hdf.EvaluatedRequirement, string) {
	req, key, present := decodeCarried(vuln)
	if present && req == nil {
		log.Printf("WARNING: gitlab-to-hdf: vulnerability %q carries a details[\"hdf\"] requirement that is not valid HDF; mapped from the report instead", vuln.ID)
	}
	return req, key
}

// decodeCarried reads details["hdf"]: whether the vulnerability carries one, and
// the requirement and its canonical text when that is valid HDF. It is silent,
// so ExpectedRequirementCount can count what the conversion will produce.
func decodeCarried(vuln GitLabVulnerability) (*hdf.EvaluatedRequirement, string, bool) {
	if vuln.Details.HDF == nil || vuln.Details.HDF.Type != "code" || vuln.Details.HDF.Lang != "json" {
		return nil, "", false
	}
	value := vuln.Details.HDF.Value
	wrapped := []byte(`{"baselines":[{"name":"gitlab","requirements":[` + value + `]}]}`)
	var req hdf.EvaluatedRequirement
	if !json.Valid([]byte(value)) || !hdfvalidators.ValidateResults(hdfutil.NormalizeHDFTimestamps(wrapped)).Valid ||
		shared.DecodeHDF([]byte(value), &req) != nil {
		return nil, "", true
	}
	return &req, value, true
}

// carriagePlan decides, finding by finding, which vulnerabilities become
// requirements (ADR-0027 §5): a carried requirement is restored once, and a
// later finding with no details whose primary identifier names a requirement
// restored before it belongs to that requirement.
type carriagePlan struct {
	restoredKeys map[string]bool
	restoredIDs  map[string]bool
}

func newCarriagePlan() carriagePlan {
	return carriagePlan{restoredKeys: map[string]bool{}, restoredIDs: map[string]bool{}}
}

// converts reports whether vuln produces a requirement of its own. req and key
// are its carried requirement and canonical text, nil and "" when it has none.
func (p carriagePlan) converts(vuln GitLabVulnerability, req *hdf.EvaluatedRequirement, key string) bool {
	if req != nil {
		if p.restoredKeys[key] {
			return false
		}
		p.restoredKeys[key] = true
		p.restoredIDs[req.ID] = true
		return true
	}
	if vuln.Details.HDF != nil {
		return true // an invalid carried requirement: mapped from the report, finding by finding
	}
	if len(vuln.Identifiers) > 0 && vuln.Identifiers[0].Type == hdfRequirementIdentifier {
		return !p.restoredIDs[vuln.Identifiers[0].Value]
	}
	return true
}

// hdfRequirementIdentifier is the identifier type hdf-to-gitlab-* writes first,
// naming the requirement a finding came from.
const hdfRequirementIdentifier = "hdf_requirement"

// droppedOverrides counts the requirements carried in details["hdf"] whose
// override fields were dropped, and which fields, for one warning.
type droppedOverrides struct {
	requirements int
	fields       [4]bool
}

// overrideFields are the fields an override sets, in the order the warning names them.
var overrideFields = [4]string{"statusOverrides", "disposition", "effectiveStatus", "effectiveImpact"}

// from drops req's override fields: a report is untrusted, and an override is a
// signed, attributed record in an amendments document (ADR-0027 §5).
func (d *droppedOverrides) from(req *hdf.EvaluatedRequirement) {
	present := [4]bool{req.StatusOverrides != nil, req.Disposition != nil, req.EffectiveStatus != nil, req.EffectiveImpact != nil}
	if present == [4]bool{} {
		return
	}
	d.requirements++
	for i, p := range present {
		d.fields[i] = d.fields[i] || p
	}
	req.StatusOverrides, req.Disposition, req.EffectiveStatus, req.EffectiveImpact = nil, nil, nil, nil
}

func (d droppedOverrides) warn() {
	if d.requirements == 0 {
		return
	}
	var names []string
	for i, p := range d.fields {
		if p {
			names = append(names, overrideFields[i])
		}
	}
	log.Printf("WARNING: gitlab-to-hdf: dropped %s from %d requirement(s) carried in details[\"hdf\"]: "+
		"a report is untrusted, and an override belongs in an HDF amendments document; --trust-report-overrides keeps them",
		strings.Join(names, ", "), d.requirements)
}

// imageComponents are a Container Scanning report's images, one containerImage
// each in the order first named, with osName and osVersion when every finding on
// the image names one operating system GitLab's way (see operatingSystem).
func imageComponents(scanType string, vulns []GitLabVulnerability) []hdf.Component {
	if scanType != "container_scanning" {
		return nil
	}
	var order []string
	systems := map[string]map[string]bool{}
	for _, v := range vulns {
		if v.Location == nil || v.Location.Image == "" {
			continue
		}
		image := v.Location.Image
		if systems[image] == nil {
			order = append(order, image)
			systems[image] = map[string]bool{}
		}
		systems[image][v.Location.OperatingSystem] = true
	}
	components := make([]hdf.Component, 0, len(order))
	for _, image := range order {
		c := hdf.Component{Name: image, Type: hdf.ContainerImage}
		if osName, osVersion, ok := operatingSystem(systems[image]); ok {
			c.OSName, c.OSVersion = &osName, &osVersion
		}
		components = append(components, c)
	}
	return components
}

// operatingSystem is the one operating system every finding on an image names:
// name:version, as GitLab's premade report writes it, or name and version split
// at the first space, as its current analyzer does ("debian 11.7").
func operatingSystem(systems map[string]bool) (string, string, bool) {
	if len(systems) != 1 {
		return "", "", false
	}
	for system := range systems {
		if strings.Contains(system, ":") {
			parts := strings.Split(system, ":")
			if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
				return parts[0], parts[1], true
			}
			return "", "", false
		}
		if name, version, ok := strings.Cut(system, " "); ok && name != "" && version != "" {
			return name, version, true
		}
	}
	return "", "", false
}
