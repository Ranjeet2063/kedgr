package trivy

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"kedgr/internal/manifest"
	"kedgr/internal/strictjson"
)

type Affected struct {
	ImageID string   `json:"image_id"`
	Finding Finding  `json:"finding"`
	Servers []string `json:"servers"`
}

var errImageReport = errors.New("invalid trivy image report")

// ParseImage accepts only a complete scan of the requested immutable local image.
func ParseImage(data []byte, expectedID string) ([]Finding, error) {
	if len(data) > MaxStdoutBytes || !utf8.Valid(data) || !imageDigest.MatchString(expectedID) {
		return nil, errImageReport
	}
	root, err := scanObject(data, "SchemaVersion", "ArtifactType", "Metadata", "Results")
	if err != nil {
		return nil, errImageReport
	}
	var schema int
	if json.Unmarshal(root["SchemaVersion"], &schema) != nil || schema != 2 {
		return nil, errImageReport
	}
	artifact, err := scanString(root, "ArtifactType", false)
	if err != nil || artifact != "container_image" {
		return nil, errImageReport
	}
	metadata, err := scanObject(root["Metadata"], "ImageID")
	if err != nil {
		return nil, errImageReport
	}
	id, err := scanString(metadata, "ImageID", false)
	if err != nil || id != expectedID {
		return nil, errImageReport
	}
	results, err := scanArray(root, "Results")
	if err != nil {
		return nil, errImageReport
	}
	byKey := map[[3]string]Finding{}
	for _, data := range results {
		result, err := scanObject(data, "Target", "Class", "Vulnerabilities")
		if err != nil {
			return nil, errImageReport
		}
		target, err := scanString(result, "Target", false)
		if err != nil || !validText(target, MaxStdoutBytes, false) {
			return nil, errImageReport
		}
		class, err := scanString(result, "Class", false)
		if err != nil || (class != "os-pkgs" && class != "lang-pkgs") {
			return nil, errImageReport
		}
		records, err := scanArray(result, "Vulnerabilities")
		if err != nil {
			return nil, errImageReport
		}
		for _, record := range records {
			f, err := scanFinding(record)
			if err != nil {
				return nil, errImageReport
			}
			key := [3]string{f.Advisory, f.Package, f.Installed}
			if previous, ok := byKey[key]; ok {
				f, err = combineFinding(previous, f)
				if err != nil {
					return nil, errImageReport
				}
			}
			byKey[key] = f
		}
	}
	findings := make([]Finding, 0, len(byKey))
	for _, f := range byKey {
		if Actionable(f.Severity, f.Fixed) {
			findings = append(findings, f)
		}
	}
	if len(findings) > MaxFindings {
		return nil, errImageReport
	}
	slices.SortFunc(findings, compareFinding)
	return findings, nil
}

// scanObject checks the entire JSON tree for duplicates, while unrelated Trivy
// members remain allowed. A case alias must not turn a finding array into absence.
func scanObject(data []byte, keys ...string) (map[string]json.RawMessage, error) {
	var object map[string]json.RawMessage
	if strictjson.Unmarshal(data, &object) != nil || object == nil || len(bytes.TrimSpace(data)) == 0 || bytes.TrimSpace(data)[0] != '{' {
		return nil, errImageReport
	}
	for key := range object {
		for _, known := range keys {
			if key != known && strings.EqualFold(key, known) {
				return nil, errImageReport
			}
		}
	}
	return object, nil
}
func scanString(object map[string]json.RawMessage, key string, optional bool) (string, error) {
	data, ok := object[key]
	if !ok && optional {
		return "", nil
	}
	var text string
	if !ok || bytes.Equal(bytes.TrimSpace(data), []byte("null")) || json.Unmarshal(data, &text) != nil {
		return "", errImageReport
	}
	return text, nil
}
func scanArray(object map[string]json.RawMessage, key string) ([]json.RawMessage, error) {
	data, ok := object[key]
	if !ok {
		return nil, nil
	}
	var records []json.RawMessage
	if json.Unmarshal(data, &records) != nil || records == nil {
		return nil, errImageReport
	}
	return records, nil
}
func scanFinding(data []byte) (Finding, error) {
	object, err := scanObject(data, "VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion", "Severity")
	if err != nil {
		return Finding{}, errImageReport
	}
	var f Finding
	for _, field := range []struct {
		key      string
		value    *string
		optional bool
	}{
		{"VulnerabilityID", &f.Advisory, false}, {"PkgName", &f.Package, false}, {"InstalledVersion", &f.Installed, false}, {"FixedVersion", &f.Fixed, true}, {"Severity", &f.Severity, false},
	} {
		*field.value, err = scanString(object, field.key, field.optional)
		if err != nil {
			return Finding{}, errImageReport
		}
	}
	if !validFinding(f) {
		return Finding{}, errImageReport
	}
	f.Fixed, err = combineFixes(f.Fixed, "")
	return f, err
}

func Actionable(severity, fixed string) bool {
	if severity == "CRITICAL" {
		return true
	}
	if severity == "HIGH" {
		for _, fix := range strings.Split(fixed, ",") {
			if strings.TrimSpace(fix) != "" {
				return true
			}
		}
	}
	return false
}
func severityOrder(severity string) int {
	switch severity {
	case "CRITICAL":
		return 0
	case "HIGH":
		return 1
	case "MEDIUM":
		return 2
	case "LOW":
		return 3
	default:
		return 4
	}
}
func compareFinding(a, b Finding) int {
	return cmp.Or(cmp.Compare(severityOrder(a.Severity), severityOrder(b.Severity)), cmp.Compare(a.Advisory, b.Advisory), cmp.Compare(a.Package, b.Package), cmp.Compare(a.Installed, b.Installed))
}
func combineFixes(a, b string) (string, error) {
	fixes := []string{}
	for _, text := range []string{a, b} {
		for _, fix := range strings.Split(text, ",") {
			if fix = strings.TrimSpace(fix); fix != "" {
				fixes = append(fixes, fix)
			}
		}
	}
	slices.Sort(fixes)
	fixed := strings.Join(slices.Compact(fixes), ", ")
	if !validText(fixed, MaxFixedBytes, true) {
		return "", errImageReport
	}
	return fixed, nil
}
func combineFinding(a, b Finding) (Finding, error) {
	if severityOrder(b.Severity) < severityOrder(a.Severity) {
		a.Severity = b.Severity
	}
	fixed, err := combineFixes(a.Fixed, b.Fixed)
	a.Fixed = fixed
	return a, err
}

// Detail formats validated contributions without exposing raw scanner fields.
func Detail(findings []Affected, incomplete bool) string {
	byKey := map[[4]string]Affected{}
	for _, affected := range findings {
		if !imageDigest.MatchString(affected.ImageID) || !validFinding(affected.Finding) {
			return "coverage incomplete; invalid findings"
		}
		for _, server := range affected.Servers {
			if !manifest.ValidServerName(server) {
				return "coverage incomplete; invalid findings"
			}
		}
		affected.Servers = slices.Clone(affected.Servers)
		key := [4]string{affected.ImageID, affected.Finding.Advisory, affected.Finding.Package, affected.Finding.Installed}
		if previous, ok := byKey[key]; ok {
			combined, err := combineFinding(previous.Finding, affected.Finding)
			if err != nil {
				return "coverage incomplete; invalid findings"
			}
			affected.Finding = combined
			affected.Servers = append(affected.Servers, previous.Servers...)
		}
		slices.Sort(affected.Servers)
		affected.Servers = slices.Compact(affected.Servers)
		byKey[key] = affected
	}
	ordered := make([]Affected, 0, len(byKey))
	critical, high := 0, 0
	for _, affected := range byKey {
		if !Actionable(affected.Finding.Severity, affected.Finding.Fixed) {
			continue
		}
		if affected.Finding.Severity == "CRITICAL" {
			critical++
		} else {
			high++
		}
		ordered = append(ordered, affected)
	}
	slices.SortFunc(ordered, func(a, b Affected) int {
		return cmp.Or(compareFinding(a.Finding, b.Finding), cmp.Compare(a.ImageID, b.ImageID))
	})
	detail := fmt.Sprintf("%d critical, %d high", critical, high)
	if incomplete {
		detail += "; coverage incomplete"
	}
	for _, affected := range ordered[:min(len(ordered), MaxSampleFindings)] {
		f := affected.Finding
		fix := "no fix"
		if f.Fixed != "" {
			fix = "fix " + f.Fixed
		}
		detail += fmt.Sprintf("; %s %s %s (%s) [%s]", f.Advisory, f.Package, f.Installed, fix, strings.Join(affected.Servers, ", "))
	}
	return boundDetail(detail)
}
func boundDetail(text string) string {
	if len(text) <= MaxDetailBytes {
		return text
	}
	cut := MaxDetailBytes - 3
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "..."
}
