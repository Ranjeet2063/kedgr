package trivy

import (
	"bytes"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func pinnedReport(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name + ".json")
	if err != nil {
		t.Fatal(err)
	}
	return data
}
func scanRecord(severity, fixed string) map[string]any {
	return map[string]any{"VulnerabilityID": "GHSA-1234-abcd-5678", "PkgName": "lib", "InstalledVersion": "1", "FixedVersion": fixed, "Severity": severity}
}
func scanReport(t *testing.T, records ...map[string]any) []byte {
	t.Helper()
	return encoded(t, map[string]any{"SchemaVersion": 2, "ArtifactType": "container_image", "Metadata": map[string]any{"ImageID": imageID(1)}, "Results": []any{map[string]any{"Target": "alpine", "Class": "os-pkgs", "Vulnerabilities": records}}})
}
func TestParsePinnedTrivyReports(t *testing.T) {
	for _, tc := range []struct {
		name, id string
		want     []Finding
	}{
		{"clean", "sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc", []Finding{{Advisory: "CVE-2026-107891", Package: "musl", Installed: "1.2.5-r3", Fixed: "1.2.5-r4", Severity: "HIGH"}, {Advisory: "CVE-2026-107891", Package: "musl-utils", Installed: "1.2.5-r3", Fixed: "1.2.5-r4", Severity: "HIGH"}}},
		{"vulnerable", "sha256:a77aa70e641402a21411b92b721c58d10f23b50ae5fdd2333efd22d166e1e5f7", []Finding{{Advisory: "CVE-2025-68121", Package: "stdlib", Installed: "v1.24.6", Fixed: "1.24.13, 1.25.7, 1.26.0-rc.3", Severity: "CRITICAL"}, {Advisory: "CVE-2026-140044", Package: "busybox", Installed: "1.37.0-r31", Fixed: "1.37.0-r32", Severity: "HIGH"}}},
		{"no-package", "sha256:024f72ecae673edb15e97a56739fd6c8a44a67f71bb8fcb729b1fa430c617b75", []Finding{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseImage(pinnedReport(t, tc.name), tc.id)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("findings = %+v, want %+v", got, tc.want)
			}
		})
	}
}
func TestParseImageRequiresMatchingImmutableID(t *testing.T) {
	good := pinnedReport(t, "no-package")
	id := "sha256:024f72ecae673edb15e97a56739fd6c8a44a67f71bb8fcb729b1fa430c617b75"
	for _, tc := range []struct {
		name     string
		data     []byte
		expected string
	}{
		{"matching malformed", bytes.Replace(good, []byte(id), []byte("sha256:123"), 1), "sha256:123"},
		{"mismatch", good, imageID(2)}, {"bad expected", good, "tag:latest"}, {"missing", bytes.Replace(good, []byte(`"ImageID"`), []byte(`"OtherID"`), 1), id}, {"bad image", bytes.Replace(good, []byte(id), []byte("sha256:123"), 1), id}, {"uppercase", bytes.Replace(good, []byte(id), []byte(strings.ToUpper(id)), 1), id}, {"missing metadata", []byte(`{"SchemaVersion":2,"ArtifactType":"container_image"}`), id},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseImage(tc.data, tc.expected)
			if err == nil || got != nil {
				t.Fatalf("accepted unproven identity: %+v, %v", got, err)
			}
		})
	}
}
func TestActionableIncludesUnfixedCritical(t *testing.T) {
	for _, tc := range []struct {
		severity, fixed string
		want            bool
	}{{"CRITICAL", "", true}, {"CRITICAL", " ", true}, {"HIGH", "", false}, {"HIGH", " \t\n ", false}, {"HIGH", ", ,", false}, {"HIGH", " 1.2, 2.0 ", true}, {"MEDIUM", "2", false}, {"LOW", "2", false}, {"UNKNOWN", "2", false}} {
		if got := Actionable(tc.severity, tc.fixed); got != tc.want {
			t.Errorf("Actionable(%q,%q) = %v, want %v", tc.severity, tc.fixed, got, tc.want)
		}
	}
	got, err := ParseImage(scanReport(t, scanRecord("CRITICAL", ""), scanRecord("UNKNOWN", "")), imageID(1))
	if err != nil || len(got) != 1 || got[0].Severity != "CRITICAL" {
		t.Fatalf("unfixed critical and UNKNOWN = %+v, %v", got, err)
	}
	omitted := scanRecord("CRITICAL", "")
	delete(omitted, "FixedVersion")
	findings, err := ParseImage(scanReport(t, omitted), imageID(1))
	if err != nil || len(findings) != 1 || findings[0].Fixed != "" {
		t.Fatalf("omitted critical fix = %+v, %v", findings, err)
	}

}
func TestInvalidTrivySeverityRefusesAssessment(t *testing.T) {
	for _, severity := range []string{"", "high", "UNRATED", "FUTURE"} {
		t.Run(severity, func(t *testing.T) {
			got, err := ParseImage(scanReport(t, scanRecord(severity, "2")), imageID(1))
			if err == nil || got != nil {
				t.Fatalf("accepted severity %q: %+v, %v", severity, got, err)
			}
		})
	}
	missing := scanRecord("HIGH", "2")
	delete(missing, "Severity")
	if _, err := ParseImage(scanReport(t, missing), imageID(1)); err == nil {
		t.Error("accepted missing severity")
	}
	got, err := ParseImage(scanReport(t, scanRecord("UNKNOWN", "")), imageID(1))
	if err != nil || got == nil || len(got) != 0 {
		t.Errorf("UNKNOWN = %+v, %v", got, err)
	}
}
func TestReportCannotHideFindingsInMalformedJSON(t *testing.T) {
	good := scanReport(t, scanRecord("HIGH", "2"))
	cases := map[string][]byte{
		"empty object": []byte(`{}`), "wrong schema": bytes.Replace(good, []byte(`"SchemaVersion":2`), []byte(`"SchemaVersion":3`), 1), "wrong artifact": bytes.Replace(good, []byte(`"container_image"`), []byte(`"filesystem"`), 1),
		"duplicate root":      bytes.Replace(good, []byte(`"SchemaVersion":2`), []byte(`"SchemaVersion":2,"SchemaVersion":2`), 1),
		"duplicate nested":    bytes.Replace(good, []byte(`"Severity":"HIGH"`), []byte(`"Severity":"HIGH","Severity":"LOW"`), 1),
		"duplicate unrelated": bytes.Replace(good, []byte(`"Metadata":{`), []byte(`"Metadata":{"Extra":{"a":1,"a":2},`), 1),
		"truncated":           good[:len(good)-2], "trailing document": append(bytes.Clone(good), []byte(` {}`)...), "null results": bytes.Replace(good, []byte(`"Results":[`), []byte(`"Results":null,"Other":[`), 1),
		"null result": scanReport(t, nil), "null vulnerabilities": scanReport(t), "wrong record type": bytes.Replace(good, []byte(`"InstalledVersion":"1"`), []byte(`"InstalledVersion":1`), 1),
		"unsafe record": bytes.Replace(good, []byte(`"PkgName":"lib"`), []byte(`"PkgName":"lib\nSENTINEL_SECRET"`), 1),
		"invalid utf8":  bytes.Replace(good, []byte(`"PkgName":"lib"`), append([]byte(`"PkgName":"`), 255, '"'), 1),
	}
	for _, key := range []string{"SchemaVersion", "ArtifactType", "Metadata", "ImageID", "Results", "Target", "Class", "Vulnerabilities", "Severity", "VulnerabilityID", "PkgName", "InstalledVersion", "FixedVersion"} {
		cases["case alias/"+key] = bytes.Replace(good, []byte(`"`+key+`"`), []byte(`"`+strings.ToLower(key)+`"`), 1)
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			previous := []Finding{{Advisory: "CVE-previous", Package: "lib", Installed: "0", Severity: "CRITICAL"}}
			retained := previous
			state := Succeeded
			findings, err := ParseImage(data, imageID(1))
			if err != nil {
				state = Failed
			} else {
				retained = findings
			}
			if state != Failed {
				t.Fatalf("malformed report reached caller success: %+v", findings)
			}
			if findings != nil || !reflect.DeepEqual(retained, previous) {
				t.Fatal("failed parse returned findings or cleared caller's prior assessment")
			}
			if strings.Contains(err.Error(), "SENTINEL_SECRET") {
				t.Fatal("parser error exposed raw input")
			}
		})
	}
	t.Run("byte bound", func(t *testing.T) {
		exact := append(bytes.Clone(good), bytes.Repeat([]byte(" "), 32*1024*1024-len(good))...)
		if _, err := ParseImage(exact, imageID(1)); err != nil {
			t.Fatal(err)
		}
		if got, err := ParseImage(append(exact, ' '), imageID(1)); err == nil || got != nil {
			t.Fatal("accepted stdout beyond 32 MiB")
		}
	})

	t.Run("record bound", func(t *testing.T) {
		records := make([]map[string]any, 16385)
		for n := range records {
			records[n] = scanRecord("HIGH", "2")
			records[n]["PkgName"] = fmt.Sprintf("lib%d", n)
		}
		if got, err := ParseImage(scanReport(t, records[:16384]...), imageID(1)); err != nil || len(got) != 16384 {
			t.Fatalf("exact record bound = %d, %v", len(got), err)
		}
		if got, err := ParseImage(scanReport(t, records...), imageID(1)); err == nil || got != nil {
			t.Fatal("accepted more than 16384 actionable findings")
		}
	})
	t.Run("unrelated fields", func(t *testing.T) {
		data := bytes.Replace(good, []byte(`"SchemaVersion":2`), []byte(`"SchemaVersion":2,"Description":"SENTINEL_SECRET","Unrelated":{"ok":true}`), 1)
		got, err := ParseImage(data, imageID(1))
		if err != nil || len(got) != 1 || strings.Contains(string(encoded(t, got)), "SENTINEL_SECRET") {
			t.Fatalf("unrelated fields = %+v, %v", got, err)
		}
	})
}
func TestFindingDetailIsBoundedAndSafe(t *testing.T) {
	a := scanRecord("HIGH", "3, 2")
	a["VulnerabilityID"] = "GHSA-z"
	b := scanRecord("CRITICAL", "4")
	b["VulnerabilityID"] = "GHSA-z"
	got, err := ParseImage(scanReport(t, a, b), imageID(1))
	want := []Finding{{Advisory: "GHSA-z", Package: "lib", Installed: "1", Fixed: "2, 3, 4", Severity: "CRITICAL"}}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("deduplicated findings = %+v, %v; want %+v", got, err, want)
	}

	overflowA := scanRecord("HIGH", strings.Repeat("a", 128))
	overflowB := scanRecord("HIGH", strings.Repeat("b", 128))
	if got, err := ParseImage(scanReport(t, overflowA, overflowB), imageID(1)); err == nil || got != nil {
		t.Fatal("accepted combined fixes exceeding 256 bytes")
	}
	high := Affected{ImageID: imageID(1), Finding: Finding{Advisory: "A-HIGH", Package: "lib", Installed: "1", Fixed: "3", Severity: "HIGH"}, Servers: []string{"beta"}}
	critical := Affected{ImageID: imageID(2), Finding: Finding{Advisory: "Z-CRITICAL", Package: "core", Installed: "1", Fixed: "2", Severity: "CRITICAL"}, Servers: []string{"beta", "alpha"}}
	duplicate := critical
	duplicate.Servers = []string{"gamma", "alpha"}
	duplicate.Finding.Fixed = "4"
	detail := Detail([]Affected{high, critical, duplicate}, true)
	if !strings.HasPrefix(detail, "1 critical, 1 high") || !strings.Contains(detail, "coverage incomplete") {
		t.Fatalf("missing counts or coverage: %q", detail)
	}
	if !strings.Contains(detail, "Z-CRITICAL") || strings.Index(detail, "Z-CRITICAL") > strings.Index(detail, "A-HIGH") {
		t.Fatalf("critical is not the first sample: %q", detail)
	}
	if strings.Count(detail, "Z-CRITICAL") != 1 || !strings.Contains(detail, "2, 4") || !strings.Contains(detail, "alpha, beta, gamma") {
		t.Fatalf("missing deduplicated fixes or servers: %q", detail)
	}
	if detail != Detail([]Affected{duplicate, critical, high}, true) {
		t.Fatal("detail depends on input order")
	}
	many := []Affected{}
	for n := 0; n < 4; n++ {
		f := high
		f.Finding.Advisory = "CVE-2026-" + string(rune('a'+n))
		many = append(many, f)
	}
	if got := Detail(many, false); strings.Contains(got, "CVE-2026-d") || !strings.HasPrefix(got, "0 critical, 4 high") {
		t.Errorf("sample bound or count: %q", got)
	}
	long := critical
	long.Finding.Package = strings.Repeat("界", 85)
	long.Finding.Installed = strings.Repeat("i", 128)
	long.Finding.Fixed = strings.Repeat("f", 256)
	long.Finding.Advisory = strings.Repeat("A", 128)
	output := Detail([]Affected{long}, false)
	if len(output) > 512 || !utf8.ValidString(output) {
		t.Fatalf("unsafe detail: %d bytes, valid UTF-8=%v", len(output), utf8.ValidString(output))
	}
	for n := 1; n <= 3; n++ {
		boundary := long
		boundary.Finding.Package = strings.Repeat("p", 256)
		boundary.Finding.Installed = strings.Repeat("i", n)
		boundary.Finding.Fixed = strings.Repeat("界", 85)
		text := Detail([]Affected{boundary}, false)
		if len(text) > 512 || !utf8.ValidString(text) {
			t.Errorf("detail cut a rune at alignment %d: %q", n, text)
		}
	}
	for _, field := range []string{"package", "server"} {
		dirty := critical
		dirty.Servers = []string{"alpha"}
		if field == "package" {
			dirty.Finding.Package = "\x1bSENTINEL_SECRET"
		} else {
			dirty.Servers = []string{"\nSENTINEL_SECRET"}
		}
		if got := Detail([]Affected{dirty}, false); strings.Contains(got, "SENTINEL_SECRET") || strings.ContainsAny(got, "\r\n\x1b") || !strings.Contains(got, "incomplete") {
			t.Errorf("unsafe %s detail: %q", field, got)
		}
	}
	if got := Detail(nil, false); got != "0 critical, 0 high" {
		t.Errorf("clean detail = %q", got)
	}
}
