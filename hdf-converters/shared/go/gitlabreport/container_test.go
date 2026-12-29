package gitlabreport

import (
	"strings"
	"testing"

	hdf "github.com/mitre/hdf-libs/hdf-schema/dist/go/v3"
	testhdf "github.com/mitre/hdf-libs/hdf-schema/testhdf/go/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func containerImage(name, osName, osVersion string, baselines ...string) hdf.Component {
	c := hdf.Component{Name: name, Type: hdf.TargetTypeContainerImage, BaselineRefs: baselines}
	if osName != "" {
		c.OSName = &osName
	}
	if osVersion != "" {
		c.OSVersion = &osVersion
	}
	return c
}

func withImages(doc hdf.HDFResults, images ...hdf.Component) hdf.HDFResults {
	doc.Components = images
	return doc
}

func pkgOf(name, version string) hdf.AffectedPackage {
	eco := hdf.Generic
	return hdf.AffectedPackage{Name: &name, Version: &version, Ecosystem: &eco}
}

// buildContainer runs Build and returns the findings and what was skipped.
func buildContainer(t *testing.T, doc hdf.HDFResults) ([]any, map[string]int) {
	t.Helper()
	built, err := Build(marshal(t, doc), ContainerScanning, testConverter, "9.9.9", Options{}, mustSchema(t, ContainerScanning, DefaultVersion))
	require.NoError(t, err)
	require.NoError(t, Validate(built.Document, mustSchema(t, ContainerScanning, DefaultVersion)))
	return built.Document["vulnerabilities"].([]any), built.Skipped
}

func locationOf(v any) map[string]any { return v.(map[string]any)["location"].(map[string]any) }

// One finding per affectedPackages entry, on the only image, with its
// operating system as osName:osVersion, the form GitLab's own report uses.
func TestContainer_OneFindingPerPackageOnTheOnlyImage(t *testing.T) {
	doc := withImages(testhdf.Results(failed("R", withPackages(pkgOf("glibc", "2.24"), pkgOf("perl", "5.24")))),
		containerImage("registry.example/app:1", "debian", "9"))
	found, skipped := buildContainer(t, doc)
	require.Len(t, found, 2)
	assert.Equal(t, map[string]int{}, skipped)
	assert.Equal(t, map[string]any{
		"image": "registry.example/app:1", "operating_system": "debian:9",
		"dependency": map[string]any{"package": map[string]any{"name": "glibc"}, "version": "2.24"},
	}, locationOf(found[0]))
	assert.Equal(t, "perl", locationOf(found[1])["dependency"].(map[string]any)["package"].(map[string]any)["name"])
}

// The id key carries the image and the package (ADR-0027 §4): Python's hashlib
// over the URL namespace and the prefix + "test\x00R\x00\x00\x00img\x00glibc\x002.24".
func TestContainer_IDKeyHasTheImageAndThePackage(t *testing.T) {
	doc := withImages(testhdf.Results(failed("R", withPackages(pkgOf("glibc", "2.24")))), containerImage("img", "debian", "9"))
	found, _ := buildContainer(t, doc)
	require.Len(t, found, 1)
	assert.Equal(t, "dc567594-41d9-81cd-bedf-96f02a39bf56", found[0].(map[string]any)["id"])
	other, _ := buildContainer(t, withImages(testhdf.Results(failed("R", withPackages(pkgOf("glibc", "2.24")))), containerImage("img2", "debian", "9")))
	assert.NotEqual(t, found[0].(map[string]any)["id"], other[0].(map[string]any)["id"], "another image is another finding")
}

// With several images, the one whose baselineRefs names the finding's baseline.
func TestContainer_SeveralImagesTheOneNamingTheBaseline(t *testing.T) {
	doc := withImages(testhdf.Doc(
		testhdf.Baseline("a", failed("A", withPackages(pkgOf("x", "1")))),
		testhdf.Baseline("b", failed("B", withPackages(pkgOf("y", "2")))),
	), containerImage("img-a", "alpine", "3.20", "a"), containerImage("img-b", "rhel", "8.10", "b"))
	found, skipped := buildContainer(t, doc)
	require.Len(t, found, 2)
	assert.Equal(t, map[string]int{}, skipped)
	assert.Equal(t, "img-a", locationOf(found[0])["image"])
	assert.Equal(t, "alpine:3.20", locationOf(found[0])["operating_system"])
	assert.Equal(t, "img-b", locationOf(found[1])["image"])
	assert.Equal(t, "rhel:8.10", locationOf(found[1])["operating_system"])
}

// A missing or ambiguous image skips every package of the finding, counted.
func TestContainer_MissingOrAmbiguousImageSkippedAndCounted(t *testing.T) {
	req := failed("R", withPackages(pkgOf("x", "1"), pkgOf("y", "2")))
	cases := map[string]struct {
		images []hdf.Component
		reason string
	}{
		"no image":                   {nil, SkipNoImage},
		"an image with no name":      {[]hdf.Component{containerImage("", "debian", "9")}, SkipNoImage},
		"several, none for it":       {[]hdf.Component{containerImage("a", "d", "9"), containerImage("b", "d", "9")}, SkipAmbiguousImage},
		"several, two for it":        {[]hdf.Component{containerImage("a", "d", "9", "test"), containerImage("b", "d", "9", "test")}, SkipAmbiguousImage},
		"a host is not an image":     {[]hdf.Component{{Name: "h", Type: hdf.Host}}, SkipNoImage},
		"no osName":                  {[]hdf.Component{containerImage("a", "", "9")}, SkipNoOperatingSystem},
		"no osVersion":               {[]hdf.Component{containerImage("a", "debian", "")}, SkipNoOperatingSystem},
		"one image, other baselines": {[]hdf.Component{containerImage("a", "d", "9", "elsewhere")}, ""},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			found, skipped := buildContainer(t, withImages(testhdf.Results(req), c.images...))
			if c.reason == "" {
				assert.Len(t, found, 2, "the only image is the image, whatever its baselineRefs")
				return
			}
			assert.Empty(t, found)
			assert.Equal(t, map[string]int{c.reason: 2}, skipped)
		})
	}
}

// A requirement with an empty id gives no identifier, so each of its packages is
// skipped and counted, as SAST's places are, and the rest of the report is written.
func TestContainer_EmptyRequirementIDIsSkippedAndCounted(t *testing.T) {
	doc := withImages(testhdf.Results(
		failed("", withPackages(pkgOf("glibc", "2.24"), pkgOf("perl", "5.24"))),
		failed("KEEP", withPackages(pkgOf("zlib", "1.2"))),
	), containerImage("img", "debian", "9"))
	found, skipped := buildContainer(t, doc)
	require.Len(t, found, 1)
	assert.Equal(t, "zlib", locationOf(found[0])["dependency"].(map[string]any)["package"].(map[string]any)["name"])
	assert.Equal(t, map[string]int{SkipNoID: 2}, skipped)
}

// A package with no version, or none at all, is skipped and counted: never a
// placeholder version.
func TestContainer_PackageWithNoVersionOrNoPackageSkipped(t *testing.T) {
	cpeOnly := hdf.AffectedPackage{Cpe: ptr("cpe:2.3:a:x:x:1:*:*:*:*:*:*:*")}
	doc := withImages(testhdf.Results(
		failed("R", withPackages(pkgOf("x", "1"), cpeOnly)),
		failed("S"),
	), containerImage("img", "debian", "9"))
	found, skipped := buildContainer(t, doc)
	require.Len(t, found, 1)
	assert.Equal(t, map[string]int{SkipNoPackageVersion: 1, SkipNoPackage: 1}, skipped)
}

// A package with a name but no version is skipped and counted, not written
// with an empty version.
func TestContainer_PackageWithANameButNoVersionSkipped(t *testing.T) {
	eco := hdf.Generic
	nameOnly := hdf.AffectedPackage{Name: ptr("perl"), Ecosystem: &eco}
	doc := withImages(testhdf.Results(failed("R", withPackages(pkgOf("glibc", "2.24"), nameOnly))),
		containerImage("img", "debian", "9"))
	found, skipped := buildContainer(t, doc)
	require.Len(t, found, 1)
	assert.Equal(t, "glibc", locationOf(found[0])["dependency"].(map[string]any)["package"].(map[string]any)["name"])
	assert.Equal(t, map[string]int{SkipNoPackageVersion: 1}, skipped)
}

// A purl names the package, as for every security report; the same package
// twice is one finding.
func TestContainer_PurlNamesThePackageRepeatsWrittenOnce(t *testing.T) {
	purl := hdf.AffectedPackage{Purl: ptr("pkg:deb/debian/glibc@2.24?distro=debian-9")}
	doc := withImages(testhdf.Results(failed("R", withPackages(purl, purl))), containerImage("img", "debian", "9"))
	found, _ := buildContainer(t, doc)
	require.Len(t, found, 1)
	assert.Equal(t, map[string]any{"package": map[string]any{"name": "glibc"}, "version": "2.24"}, locationOf(found[0])["dependency"])
}

// An operating-system purl (apk, deb, rpm) names the package without its
// namespace, as GitLab's own report writes glibc; other types keep it.
func TestContainer_OperatingSystemPurlDropsTheNamespace(t *testing.T) {
	for purl, want := range map[string]string{
		"pkg:apk/alpine/apk-tools@2.10.4-r3?arch=x86_64":       "apk-tools",
		"pkg:deb/debian/glibc@2.24":                            "glibc",
		"pkg:rpm/redhat/openssl@1.1.1k":                        "openssl",
		"pkg:RPM/redhat/curl@7.61.1":                           "curl",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1": "org.apache.logging.log4j/log4j-core",
		"pkg:npm/%40babel/core@7.0.0":                          "@babel/core",
		"pkg:apk/busybox@1.31.1":                               "busybox",
	} {
		t.Run(purl, func(t *testing.T) {
			p := hdf.AffectedPackage{Purl: ptr(purl)}
			doc := withImages(testhdf.Results(failed("R", withPackages(p))), containerImage("img", "alpine", "3.11.3"))
			found, _ := buildContainer(t, doc)
			require.Len(t, found, 1)
			assert.Equal(t, want, locationOf(found[0])["dependency"].(map[string]any)["package"].(map[string]any)["name"])
		})
	}
}

const containerRecord = `{"id":"c1","identifiers":[{"type":"cve","name":"CVE-1","value":"CVE-1"}],"severity":"High",` +
	`"location":{"image":"gl-img","operating_system":"debian:9","dependency":{"package":{"name":"glibc"},"version":"2.24"}}}`

// A GitLab Container Scanning record restores its own location, whatever the
// document's components say.
func TestContainer_GitLabOriginRestoresItsLocation(t *testing.T) {
	doc := fromGitLab(ContainerScanning, failed("R", record(containerRecord), withPackages(pkgOf("other", "9"))))
	found, skipped := buildContainer(t, doc)
	require.Len(t, found, 1)
	assert.Equal(t, map[string]int{}, skipped)
	v := found[0].(map[string]any)
	assert.Equal(t, "c1", v["id"])
	assert.Equal(t, "gl-img", locationOf(v)["image"])
	assert.Equal(t, "High", v["severity"])
}

// A record missing any member Container Scanning requires is not restored, and
// the finding is derived instead; a SAST record is never a Container Scanning one.
func TestContainer_UnusableOrForeignRecordIsDerived(t *testing.T) {
	for name, content := range map[string]string{
		"no image":            `{"id":"c","identifiers":[{"type":"cve","name":"C","value":"C"}],"location":{"operating_system":"d:9","dependency":{"package":{"name":"g"},"version":"1"}}}`,
		"no operating_system": `{"id":"c","identifiers":[{"type":"cve","name":"C","value":"C"}],"location":{"image":"i","dependency":{"package":{"name":"g"},"version":"1"}}}`,
		"no version":          `{"id":"c","identifiers":[{"type":"cve","name":"C","value":"C"}],"location":{"image":"i","operating_system":"d:9","dependency":{"package":{"name":"g"}}}}`,
	} {
		t.Run(name, func(t *testing.T) {
			doc := fromGitLab(ContainerScanning, failed("R", record(content)))
			found, skipped := buildContainer(t, doc)
			assert.Empty(t, found)
			assert.Equal(t, map[string]int{SkipNoPackage: 1}, skipped)
		})
	}
	sast := withImages(fromGitLab(SAST, failed("R", record(containerRecord), withPackages(pkgOf("x", "1")))), containerImage("img", "debian", "9"))
	found, _ := buildContainer(t, sast)
	require.Len(t, found, 1)
	assert.Equal(t, "img", locationOf(found[0])["image"], "a SAST document's record is not restored here")
}

// Container Scanning writes no dependency_files, at any version.
func TestContainer_HasNoDependencyFiles(t *testing.T) {
	doc := withImages(testhdf.Results(failed("R", withPackages(pkgOf("x", "1")))), containerImage("img", "debian", "9"))
	for _, version := range Versions {
		report := export(t, ContainerScanning, doc, Options{Version: version})
		assert.NotContains(t, report, "dependency_files", version)
		assert.Equal(t, "container_scanning", report["scan"].(map[string]any)["type"])
	}
}

// GitLab's analyzer writes no name, and GitLab then titles the finding itself.
// The title gitlab-to-hdf fell back to is the record's id; writing it as name
// would title the finding with that id, so a record with no name is written
// with none unless the title was changed.
func TestContainer_GitLabOriginWithNoNameWritesNone(t *testing.T) {
	named := strings.Replace(containerRecord, `"id":"c1",`, `"id":"c1","name":"Named",`, 1)
	for name, tc := range map[string]struct{ title, record, want string }{
		"no name, the id as title": {"c1", containerRecord, ""},
		"no name, a changed title": {"glibc on gl-img", containerRecord, "glibc on gl-img"},
		"named":                    {"Named", named, "Named"},
	} {
		t.Run(name, func(t *testing.T) {
			doc := fromGitLab(ContainerScanning, failed("R", testhdf.Title(tc.title), record(tc.record)))
			found, _ := buildContainer(t, doc)
			require.Len(t, found, 1)
			got, has := found[0].(map[string]any)["name"]
			if tc.want == "" {
				assert.False(t, has, "name written: %v", got)
				return
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

// A record's own details are restored, without a details["hdf"] it carried;
// --gitlab-hdf-details adds the requirement's to them.
func TestContainer_GitLabOriginRestoresItsDetails(t *testing.T) {
	withDetails := strings.Replace(containerRecord, `"severity":"High",`, `"severity":"High","details":{`+
		`"vendor_status":{"name":"Vendor Status","type":"text","value":"affected"},`+
		`"hdf":{"name":"HDF requirement","type":"code","lang":"json","value":"{}"}},`, 1)
	doc := fromGitLab(ContainerScanning, failed("R", record(withDetails)))
	vendor := map[string]any{"name": "Vendor Status", "type": "text", "value": "affected"}

	found, _ := buildContainer(t, doc)
	require.Len(t, found, 1)
	assert.Equal(t, map[string]any{"vendor_status": vendor}, found[0].(map[string]any)["details"])

	report := export(t, ContainerScanning, doc, Options{HDFDetails: true})
	details := vulns(t, report)[0]["details"].(map[string]any)
	assert.Equal(t, vendor, details["vendor_status"])
	require.Contains(t, details, detailsKey)
	assert.NotEqual(t, "{}", details[detailsKey].(map[string]any)["value"], "the carried hdf entry is replaced by the requirement's")
}
