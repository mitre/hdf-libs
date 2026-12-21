package gitlabreport

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"

	"github.com/mitre/hdf-libs/hdf-converters/v3/shared/go/exportmap"
)

// SkipNoLine is why a Code Quality finding with a file but no line is skipped:
// GitLab requires location.lines.begin.
const SkipNoLine = "no line"

// codeQualitySeverities is ADR-0027 §6's scale moved one step down.
var codeQualitySeverities = map[string]string{
	"Critical": "blocker", "High": "critical", "Medium": "major", "Low": "minor", "Info": "info", "Unknown": "info",
}

// codeQualityLevels is the severity vocabulary of GitLab's field table, in order.
var codeQualityLevels = []string{"info", "minor", "major", "critical", "blocker"}

// CodeQualityReport is a built Code Quality report and the findings not written.
type CodeQualityReport struct {
	Issues  []interface{}
	Skipped map[string]int
	// Rerooted counts the issues whose absolute path was written as repo-relative.
	Rerooted int
	// Unwritable counts the skipped places of requirements no override cleared.
	Unwritable int
	// Unlocated counts the failed results not written again at their
	// requirement's location, having none of their own (ADR-0027 §2).
	Unlocated int
}

// ExportCodeQuality builds a GitLab Code Quality report (ADR-0027 §8), checks it
// against GitLab's documented field table, and encodes it. A report that fails
// the check is an error, never output.
func ExportCodeQuality(input []byte, converterName string, opts Options) ([]byte, error) {
	if opts.Version != "" {
		return nil, fmt.Errorf("%s: GitLab Code Quality has no schema versions; drop %q", converterName, "@"+opts.Version)
	}
	report, err := BuildCodeQuality(input, converterName, opts)
	if err != nil {
		return nil, err
	}
	if err := CheckCodeQuality(report.Issues); err != nil {
		return nil, fmt.Errorf("%s: the report does not meet GitLab's Code Quality field table: %w", converterName, err)
	}
	warnSkipped(converterName, report.Skipped)
	warnRerooted(converterName, report.Rerooted, opts.ProjectRoot)
	warnUnlocated(converterName, report.Unlocated)
	out, err := exportmap.EncodeDocument(report.Issues)
	if err != nil {
		return nil, err
	}
	return out, emptyReport(converterName, len(report.Issues), report.Unwritable)
}

// BuildCodeQuality assembles a Code Quality report without checking it: one
// issue per distinct place a requirement failed (ADR-0027 §8).
func BuildCodeQuality(input []byte, converterName string, opts Options) (CodeQualityReport, error) {
	doc, _, considered, err := selection(input, converterName, opts.Baseline, "")
	if err != nil {
		return CodeQualityReport{}, err
	}
	report := CodeQualityReport{Issues: []interface{}{}, Skipped: map[string]int{}}
	occurrences := map[string]int{}
	written := map[string]bool{}
	kind := recordKind(doc)
	generator, _ := exportmap.AsMap(doc["generator"])
	paths := pathRule{refsAreFiles: !slices.Contains(configPathGenerators, exportmap.GetStr(generator, "name")), root: opts.ProjectRoot}
	for _, f := range considered {
		var origin map[string]interface{}
		if kind != "" {
			origin = originVulnerability(f.req, kind)
		}
		before := total(report.Skipped)
		report.add(f, codeQualitySeverities[severity(f.req, origin)], issueCounts{occurrences, written}, paths)
		// Code Quality has no flags, so a falsePositive clears its issues too.
		if f.cleared == "" {
			report.Unwritable += total(report.Skipped) - before
		}
	}
	return report, nil
}

// add writes an issue for each distinct place of f's requirement that has a file
// and a line, and counts the places it cannot write.
func (r *CodeQualityReport) add(f consideredRequirement, level string, counts issueCounts, paths pathRule) {
	id := exportmap.GetStr(f.req, "id")
	all, unlocated := places(f.req)
	if f.cleared == "" {
		r.Unlocated += unlocated
	}
	for _, p := range pathPlaces(all) {
		file, moved, reason := repoFile(p.file, paths.refsAreFiles, paths.root)
		path := repoPath(file)
		switch {
		case reason != "":
			r.Skipped[reason]++
			continue
		case !isLine(p.start):
			r.Skipped[SkipNoLine]++
			continue
		}
		description := p.message
		if description == "" {
			description = title(f.req)
		}
		key := strings.Join([]string{f.baseline, id, path, description}, "\x00")
		place := key + "\x00" + strconv.FormatFloat(p.start, 'g', -1, 64) + "\x00" + strconv.FormatFloat(p.end, 'g', -1, 64)
		if counts.written[place] {
			continue
		}
		counts.written[place] = true
		if f.cleared != "" {
			r.Skipped[clearedReason(f.cleared)]++
			continue
		}
		fingerprint := codeQualityFingerprint(f.baseline, id, path, description, strconv.Itoa(counts.occurrences[key]))
		counts.occurrences[key]++
		if moved {
			r.Rerooted++
		}
		lines := map[string]interface{}{"begin": p.start}
		if isLine(p.end) {
			lines["end"] = p.end
		}
		r.Issues = append(r.Issues, map[string]interface{}{
			"description": description,
			"check_name":  id,
			"fingerprint": fingerprint,
			"severity":    level,
			"location":    map[string]interface{}{"path": path, "lines": lines},
		})
	}
}

// issueCounts are, across a report, how many issues each baseline, requirement,
// path and description has had, and the exact places already written.
type issueCounts struct {
	occurrences map[string]int
	written     map[string]bool
}

// pathRule is how a document's refs become repository paths (ADR-0027 §2).
type pathRule struct {
	refsAreFiles bool
	root         string
}

// pathPlaces are the places with each newline-joined ref split into one per path.
func pathPlaces(in []place) []place {
	var out []place
	for _, p := range in {
		for _, ref := range splitPaths(p.file) {
			q := p
			q.file = ref
			out = append(out, q)
		}
	}
	return out
}

// repoPath drops the leading "./" GitLab's field table forbids and keeps every
// other path as carried, by the owner's choice.
func repoPath(file string) string {
	for strings.HasPrefix(file, "./") {
		file = file[2:]
	}
	return file
}

// maxLine is 2^53-1, the largest whole number Go and JavaScript both hold exactly.
const maxLine = 1<<53 - 1

// isLine is a line both languages read the same: a whole number from 1 to maxLine.
func isLine(v float64) bool {
	return v >= 1 && v <= maxLine && v == math.Trunc(v)
}

func codeQualityFingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

// CheckCodeQuality asserts GitLab's documented Code Quality field table, which
// stands in for the schema GitLab does not publish (ADR-0027 §8).
func CheckCodeQuality(issues []interface{}) error {
	for i, raw := range issues {
		issue, ok := exportmap.AsMap(raw)
		if !ok {
			return fmt.Errorf("issue %d is not an object", i)
		}
		if err := checkIssue(issue); err != nil {
			return fmt.Errorf("issue %d: %w", i, err)
		}
	}
	return nil
}

func checkIssue(issue map[string]interface{}) error {
	for _, key := range []string{"description", "check_name", "fingerprint"} {
		if s, ok := issue[key].(string); !ok || s == "" {
			return fmt.Errorf("%s must be a non-empty string", key)
		}
	}
	if s, _ := issue["severity"].(string); !slices.Contains(codeQualityLevels, s) {
		return fmt.Errorf("severity %q is not one of %s", s, strings.Join(codeQualityLevels, ", "))
	}
	loc, ok := exportmap.AsMap(issue["location"])
	if !ok {
		return fmt.Errorf("location must be an object")
	}
	path, ok := loc["path"].(string)
	if !ok || path == "" {
		return fmt.Errorf("location.path must be a non-empty string")
	}
	if strings.HasPrefix(path, "./") {
		return fmt.Errorf("location.path %q must not start with ./", path)
	}
	lines, ok := exportmap.AsMap(loc["lines"])
	if !ok {
		return fmt.Errorf("location.lines must be an object")
	}
	if !isInteger(lines["begin"]) {
		return fmt.Errorf("location.lines.begin must be an integer")
	}
	if end, present := lines["end"]; present && !isInteger(end) {
		return fmt.Errorf("location.lines.end must be an integer")
	}
	return nil
}

func isInteger(v interface{}) bool {
	f, ok := v.(float64)
	return ok && !math.IsInf(f, 0) && f == math.Trunc(f)
}
