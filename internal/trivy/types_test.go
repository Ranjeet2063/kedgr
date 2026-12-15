package trivy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
	_ "time/tzdata"
)

var testNow = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

func workload() Workload {
	return Workload{Project: "shop", Environment: "prod", App: "web", Role: "app", Kind: "image"}
}
func imageID(n int) string { return fmt.Sprintf("sha256:%064x", n) }
func report() Report {
	return Report{Version: 1, Server: "host", NodeID: "node1", Slot: testNow.Add(-time.Hour), Finished: testNow, Next: testNow.Add(23 * time.Hour), LastSuccess: testNow, Status: Succeeded, Images: []Image{}}
}
func encoded(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func TestTrivyHour(t *testing.T) {
	for _, s := range []string{"0", "2", "23"} {
		h, err := ParseHour(s)
		if err != nil || fmt.Sprint(h) != s {
			t.Errorf("ParseHour(%q) = %d, %v", s, h, err)
		}
	}
	for _, s := range []string{"", "24", "-1", "+2", " 2", "2 ", "2.0", "0 2 * * *", "256"} {
		if _, err := ParseHour(s); err == nil {
			t.Errorf("accepted hour %q", s)
		}
	}
}
func TestTrivyConfigRequiresHour(t *testing.T) {
	for _, s := range []string{`{}`, `{"hour":null}`, `{"hour":24}`, `{"hour":0,"hour":2}`, `{"Hour":2}`, `{"hour":2,"extra":0}`} {
		var c Config
		if err := json.Unmarshal([]byte(s), &c); err == nil {
			t.Errorf("accepted config %s", s)
		}
	}
	for _, s := range []string{`{"hour":0}`, `{"hour":2}`, `{"hour":23}`} {
		var c Config
		if err := json.Unmarshal([]byte(s), &c); err != nil {
			t.Errorf("config %s: %v", s, err)
		}
	}
	var host struct {
		Trivy *Config `json:"trivy"`
	}
	if err := json.Unmarshal([]byte(`{}`), &host); err != nil || host.Trivy != nil {
		t.Fatalf("disabled: %+v, %v", host, err)
	}
	if (Config{Hour: 24}).Validate() == nil {
		t.Error("accepted invalid hour")
	}
}
func TestDailyUsesServerWallClock(t *testing.T) {
	for _, tc := range []struct {
		zone, now, want string
		hour            Hour
	}{
		{"UTC", "2026-12-15T01:00:00Z", "2026-12-15T02:00:00Z", 2},
		{"Australia/Brisbane", "2026-12-15T01:00:00Z", "2026-12-15T16:00:00Z", 2},
		{"UTC", "2026-12-15T00:00:00Z", "2026-12-16T00:00:00Z", 0},
		{"UTC", "2026-12-15T01:00:00Z", "2026-12-15T23:00:00Z", 23},
		{"America/New_York", "2026-03-08T05:00:00Z", "2026-03-09T06:00:00Z", 2},
		{"America/New_York", "2026-11-01T04:00:00Z", "2026-11-01T05:00:00Z", 1},
		{"America/New_York", "2026-11-01T05:00:00Z", "2026-11-02T06:00:00Z", 1},
	} {
		t.Run(tc.zone+tc.now+fmt.Sprint(tc.hour), func(t *testing.T) {
			loc, err := time.LoadLocation(tc.zone)
			if err != nil {
				t.Fatal(err)
			}
			now, _ := time.Parse(time.RFC3339, tc.now)
			got, err := Next(tc.hour, loc, now)
			if err != nil || got.Format(time.RFC3339) != tc.want {
				t.Fatalf("next = %s, %v; want %s", got, err, tc.want)
			}
			s, err := Daily(tc.hour, loc)
			if err != nil || !s.Next(now).Equal(got) {
				t.Fatal("Daily and Next differ")
			}
		})
	}
	if _, err := Daily(24, time.UTC); err == nil {
		t.Error("accepted hour 24")
	}
	if _, err := Daily(2, nil); err == nil {
		t.Error("accepted missing zone")
	}
}
func TestReportRequiresPositiveEvidence(t *testing.T) {
	var members map[string]json.RawMessage
	json.Unmarshal(encoded(t, report()), &members)
	delete(members, "images")
	if _, err := DecodeReport(encoded(t, members), testNow); err == nil {
		t.Error("accepted missing images member")
	}
	good := report()
	if _, err := DecodeReport(encoded(t, good), testNow); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*Report){
		"missing images": func(r *Report) { r.Images = nil }, "version": func(r *Report) { r.Version = 2 }, "status": func(r *Report) { r.Status = "unknown" },
		"missing slot": func(r *Report) { r.Slot = time.Time{} }, "future finish": func(r *Report) { r.Finished = testNow.Add(time.Second) },
		"finish before slot": func(r *Report) { r.Finished = r.Slot.Add(-time.Second) }, "next before finish": func(r *Report) { r.Next = r.Slot },
		"success time": func(r *Report) { r.LastSuccess = r.Slot }, "success reason": func(r *Report) { r.Reason = "failed" },
		"server": func(r *Report) { r.Server = "bad\nserver" }, "node": func(r *Report) { r.NodeID = "" },
		"missing owners":   func(r *Report) { r.Images = []Image{{ID: imageID(1), Findings: []Finding{}}} },
		"missing findings": func(r *Report) { r.Images = []Image{{ID: imageID(1), Owners: []Workload{workload()}}} },
		"duplicate images": func(r *Report) {
			im := Image{ID: imageID(1), Owners: []Workload{workload()}, Findings: []Finding{}}
			r.Images = []Image{im, im}
		},
		"empty role": func(r *Report) {
			w := workload()
			w.Role = ""
			r.Images = []Image{{ID: imageID(1), Owners: []Workload{w}, Findings: []Finding{}}}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			r := report()
			change(&r)
			if _, err := DecodeReport(encoded(t, r), testNow); err == nil {
				t.Fatal("accepted invalid report")
			}
		})
	}
	b := encoded(t, good)
	for _, bad := range [][]byte{bytes.Replace(b, []byte(`"images":[]`), nil, 1), bytes.Replace(b, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1), append(b, []byte(` {}`)...), bytes.Repeat([]byte(" "), 4*1024*1024+1)} {
		if _, err := DecodeReport(bad, testNow); err == nil {
			t.Errorf("accepted malformed report of %d bytes", len(bad))
		}
	}
	failed := report()
	failed.Status = Failed
	failed.Reason = "inventory"
	failed.LastSuccess = failed.Slot.Add(-time.Hour)
	if err := ValidateReport(failed, testNow); err != nil {
		t.Fatal(err)
	}
	failed.LastSuccess = failed.Finished
	if err := ValidateReport(failed, testNow); err == nil {
		t.Error("failure advanced last success")
	}
	for _, severity := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN", "INVALID"} {
		r := report()
		r.Images = []Image{{ID: imageID(1), Owners: []Workload{workload()}, Findings: []Finding{{Advisory: "CVE-2026-1", Package: "lib", Installed: "1", Severity: severity}}}}
		err := ValidateReport(r, testNow)
		if (err == nil) != (severity != "INVALID") {
			t.Errorf("severity %s: %v", severity, err)
		}
	}
}
func TestInventoryRequiresCurrentImageEvidence(t *testing.T) {
	s := InventorySnapshot{Server: "host", NodeID: "node1", ObservedAt: testNow, Pairs: []RunningPair{}}
	if err := ValidateInventory(s, testNow); err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{`{"server":"host","node_id":"node1","observed_at":"2026-12-15T12:00:00Z"}`, `{"server":"host","node_id":"node1","observed_at":"2026-12-15T12:00:00Z","pairs":null}`} {
		var missing InventorySnapshot
		if err := json.Unmarshal([]byte(text), &missing); err == nil && ValidateInventory(missing, testNow) == nil {
			t.Error("accepted missing pairs")
		}
	}
	for _, id := range []string{"", "service1", "sha256:123", "sha256:" + strings.Repeat("A", 64)} {
		s.Pairs = []RunningPair{{Workload: workload(), ImageID: id}}
		if ValidateInventory(s, testNow) == nil {
			t.Errorf("accepted image %q", id)
		}
	}
	s.Pairs = []RunningPair{{Workload: workload(), ImageID: imageID(1)}}
	if err := ValidateInventory(s, testNow); err != nil {
		t.Fatal(err)
	}
	s.Pairs = append(s.Pairs, s.Pairs[0])
	if ValidateInventory(s, testNow) == nil {
		t.Error("accepted duplicate pair")
	}
	s.Pairs = []RunningPair{}
	s.ObservedAt = testNow.Add(time.Second)
	if ValidateInventory(s, testNow) == nil {
		t.Error("accepted future observation")
	}
}
func TestReportRoundTripAtLimits(t *testing.T) {
	r := report()
	for n := 0; n < 512; n++ {
		r.Images = append(r.Images, Image{ID: imageID(n), Owners: []Workload{workload()}, Findings: []Finding{}})
	}
	b := encoded(t, r)
	got, err := DecodeReport(b, testNow)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(b, encoded(t, got)) {
		t.Fatal("round trip changed bytes")
	}
	r.Images = append(r.Images, Image{ID: imageID(512), Owners: []Workload{workload()}, Findings: []Finding{}})
	if ValidateReport(r, testNow) == nil {
		t.Fatal("accepted 513 unique images")
	}
	r = report()
	r.Images = []Image{{ID: imageID(1), Owners: []Workload{workload()}, Findings: []Finding{}}}
	for _, field := range []string{"advisory", "package", "installed", "fixed"} {
		t.Run(field, func(t *testing.T) {
			f := Finding{Advisory: "CVE", Package: "lib", Installed: "1", Severity: "HIGH"}
			limit := map[string]int{"advisory": 128, "package": 256, "installed": 128, "fixed": 256}[field]
			set := func(s string) {
				switch field {
				case "advisory":
					f.Advisory = s
				case "package":
					f.Package = s
				case "installed":
					f.Installed = s
				case "fixed":
					f.Fixed = s
				}
			}
			set(strings.Repeat("x", limit))
			r.Images[0].Findings = []Finding{f}
			if err := ValidateReport(r, testNow); err != nil {
				t.Fatal(err)
			}
			set(strings.Repeat("x", limit+1))
			r.Images[0].Findings = []Finding{f}
			if ValidateReport(r, testNow) == nil {
				t.Fatal("accepted extra byte")
			}
		})
	}
	r = report()
	r.Images = []Image{{ID: imageID(2), Owners: []Workload{workload()}, Findings: []Finding{}}, {ID: imageID(1), Owners: []Workload{workload()}, Findings: []Finding{}}}
	a := encoded(t, r)
	r.Images[0], r.Images[1] = r.Images[1], r.Images[0]
	if !bytes.Equal(a, encoded(t, r)) {
		t.Error("image order changed canonical bytes")
	}
}
func TestOwnershipSeparatesAppliedProjectsAndServices(t *testing.T) {
	swarm := Owner{Workload: workload(), ServiceID: "service1", ServiceName: "shop-prod-web-app"}
	compose := Owner{Workload: Workload{Project: "shop", Environment: "prod", App: "web", Kind: "compose"}, ComposeProject: "custom-project"}
	o := Ownership{Server: "host", NodeID: "node1", Owners: []Owner{swarm, compose}}
	if err := ValidateOwnership(o); err != nil {
		t.Fatal(err)
	}
	if workload().Name() != "web/app" {
		t.Fatal("wrong workload name")
	}
	for _, owner := range []Owner{{Workload: workload()}, {Workload: workload(), ServiceID: "service1", ServiceName: "service", ComposeProject: "custom-project"}, {Workload: compose.Workload, ServiceID: "service1", ServiceName: "service"}} {
		o.Owners = []Owner{owner}
		if ValidateOwnership(o) == nil {
			t.Errorf("accepted owner %+v", owner)
		}
	}
	o.Owners = []Owner{swarm, swarm}
	if ValidateOwnership(o) == nil {
		t.Error("accepted duplicate owner")
	}
	other := swarm
	other.Workload.App = "other"
	o.Owners = []Owner{swarm, other}
	if ValidateOwnership(o) == nil {
		t.Error("accepted ambiguous physical owner")
	}
}
func TestReportRequiresPositiveEvidenceMembers(t *testing.T) {
	for _, key := range []string{"images", "version", "slot", "finished", "next", "last_success"} {
		t.Run(key, func(t *testing.T) {
			var fields map[string]json.RawMessage
			json.Unmarshal(encoded(t, report()), &fields)
			delete(fields, key)
			if _, err := DecodeReport(encoded(t, fields), testNow); err == nil {
				t.Fatalf("accepted missing %s member", key)
			}
		})
	}
	r := report()
	r.Status = Failed
	r.LastSuccess = r.Slot.Add(-time.Hour)
	r.Reason = "external diagnostic with secret"
	if ValidateReport(r, testNow) == nil {
		t.Error("accepted arbitrary diagnostic as reason")
	}
	r = report()
	r.Images = []Image{{ID: imageID(1), Owners: []Workload{workload()}, Findings: []Finding{{Advisory: "CVE", Package: "bad\x1b[0m", Installed: "1", Severity: "HIGH"}}}}
	if ValidateReport(r, testNow) == nil {
		t.Error("accepted terminal escape")
	}
}
func TestOwnershipSeparatesAppliedProjectsAndServicesWire(t *testing.T) {
	for _, s := range []string{`{"server":"host","node_id":"node1","owners":[],"extra":0}`, `{"server":"host","server":"other","node_id":"node1","owners":[]}`} {
		var o Ownership
		if json.Unmarshal([]byte(s), &o) == nil {
			t.Errorf("accepted ambiguous wire ownership: %s", s)
		}
	}
}
func TestReportRoundTripAtLimitsRecords(t *testing.T) {
	t.Run("associations", func(t *testing.T) {
		r := report()
		im := Image{ID: imageID(1), Findings: []Finding{}}
		for n := 0; n < 8192; n++ {
			w := workload()
			w.App = fmt.Sprintf("app%d", n)
			im.Owners = append(im.Owners, w)
		}
		r.Images = []Image{im}
		if _, err := DecodeReport(encoded(t, r), testNow); err != nil {
			t.Fatal(err)
		}
		w := workload()
		w.App = "overflow"
		r.Images[0].Owners = append(r.Images[0].Owners, w)
		if ValidateReport(r, testNow) == nil {
			t.Error("accepted 8193 associations")
		}
	})
	t.Run("findings", func(t *testing.T) {
		r := report()
		im := Image{ID: imageID(1), Owners: []Workload{workload()}, Findings: []Finding{}}
		for n := 0; n < 16384; n++ {
			im.Findings = append(im.Findings, Finding{Advisory: fmt.Sprintf("CVE-%d", n), Package: "lib", Installed: "1", Severity: "HIGH"})
		}
		r.Images = []Image{im}
		if _, err := DecodeReport(encoded(t, r), testNow); err != nil {
			t.Fatal(err)
		}
		r.Images[0].Findings = append(r.Images[0].Findings, Finding{Advisory: "overflow", Package: "lib", Installed: "1", Severity: "HIGH"})
		if ValidateReport(r, testNow) == nil {
			t.Error("accepted 16385 findings")
		}
	})
	t.Run("encoded report", func(t *testing.T) {
		b := encoded(t, report())
		exact := append(b, bytes.Repeat([]byte(" "), 4*1024*1024-len(b))...)
		if _, err := DecodeReport(exact, testNow); err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeReport(append(exact, ' '), testNow); err == nil {
			t.Error("accepted extra encoded byte")
		}
	})
	t.Run("canonical nested order", func(t *testing.T) {
		w := workload()
		other := w
		other.Role = "worker"
		f := Finding{Advisory: "CVE-1", Package: "lib", Installed: "1", Severity: "HIGH"}
		g := f
		g.Advisory = "CVE-2"
		r := report()
		r.Images = []Image{{ID: imageID(1), Owners: []Workload{other, w}, Findings: []Finding{g, f}}}
		a := encoded(t, r)
		if r.Images[0].Owners[0] != other || r.Images[0].Findings[0] != g {
			t.Error("marshal mutated snapshot")
		}
		r.Images[0].Owners = []Workload{w, other}
		r.Images[0].Findings = []Finding{f, g}
		if !bytes.Equal(a, encoded(t, r)) {
			t.Error("nested order changed canonical bytes")
		}
	})
}
func TestInventoryRequiresCurrentImageEvidenceLimits(t *testing.T) {
	s := InventorySnapshot{Server: "host", NodeID: "node1", ObservedAt: testNow, Pairs: []RunningPair{}}
	for n := 0; n < 8192; n++ {
		w := workload()
		w.App = fmt.Sprintf("app%d", n)
		s.Pairs = append(s.Pairs, RunningPair{Workload: w, ImageID: imageID(n % 512)})
	}
	if err := ValidateInventory(s, testNow); err != nil {
		t.Fatal(err)
	}
	s.Pairs = append(s.Pairs, RunningPair{Workload: workload(), ImageID: imageID(8192)})
	if ValidateInventory(s, testNow) == nil {
		t.Error("accepted 8193 pairs")
	}
	s.Pairs = []RunningPair{}
	b := encoded(t, s)
	b = append(append(b[:len(b)-1], bytes.Repeat([]byte(" "), 2*1024*1024-len(b))...), '}')
	var got InventorySnapshot
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(append(append(bytes.Clone(b[:len(b)-1]), ' '), '}'), &got); err == nil {
		t.Error("accepted extra inventory byte")
	}
}
func TestOwnershipSeparatesAppliedProjectsAndServicesLimits(t *testing.T) {
	o := Ownership{Server: "host", NodeID: "node1", Owners: []Owner{}}
	for n := 0; n < 4096; n++ {
		w := workload()
		w.App = fmt.Sprintf("app%d", n)
		o.Owners = append(o.Owners, Owner{Workload: w, ServiceID: fmt.Sprintf("service%d", n), ServiceName: fmt.Sprintf("service%d", n)})
	}
	if err := ValidateOwnership(o); err != nil {
		t.Fatal(err)
	}
	o.Owners = append(o.Owners, Owner{Workload: workload(), ServiceID: "extra", ServiceName: "extra"})
	if ValidateOwnership(o) == nil {
		t.Error("accepted 4097 owners")
	}
}
func TestReportRequiresPositiveEvidenceConflictingFinding(t *testing.T) {
	f := Finding{Advisory: "CVE-1", Package: "lib", Installed: "1", Fixed: "2", Severity: "HIGH"}
	other := f
	other.Fixed = "3"
	other.Severity = "CRITICAL"
	r := report()
	r.Images = []Image{{ID: imageID(1), Owners: []Workload{workload()}, Findings: []Finding{f, other}}}
	if ValidateReport(r, testNow) == nil {
		t.Error("accepted duplicate finding identity with conflicting content")
	}
}
func TestOwnershipSeparatesAppliedProjectsAndServicesNames(t *testing.T) {
	a := Owner{Workload: workload(), ServiceID: "id1", ServiceName: "service"}
	b := a
	b.ServiceID = "id2"
	b.Workload.App = "other"
	if ValidateOwnership(Ownership{Server: "host", NodeID: "node1", Owners: []Owner{a, b}}) == nil {
		t.Error("accepted ambiguous service name")
	}
	o := Ownership{Server: "host", NodeID: "node1", Owners: []Owner{}}
	raw := encoded(t, o)
	raw = append(append(raw[:len(raw)-1], bytes.Repeat([]byte(" "), 1024*1024-len(raw))...), '}')
	var got Ownership
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(append(append(bytes.Clone(raw[:len(raw)-1]), ' '), '}'), &got); err == nil {
		t.Error("accepted extra ownership byte")
	}
}

func TestInventoryRequiresCurrentImageEvidenceImageLimit(t *testing.T) {
	s := InventorySnapshot{Server: "host", NodeID: "node1", ObservedAt: testNow, Pairs: []RunningPair{}}
	for n := 0; n < 512; n++ {
		s.Pairs = append(s.Pairs, RunningPair{Workload: workload(), ImageID: imageID(n)})
	}
	if err := ValidateInventory(s, testNow); err != nil {
		t.Fatal(err)
	}
	s.Pairs = append(s.Pairs, RunningPair{Workload: workload(), ImageID: imageID(512)})
	if ValidateInventory(s, testNow) == nil {
		t.Error("accepted 513 current images")
	}
}

func TestFailedReportOwnershipUnavailableRoundTrip(t *testing.T) {
	r := report()
	r.Status = Failed
	r.Reason = "ownership unavailable"
	r.LastSuccess = r.Slot.Add(-time.Hour)
	data := encoded(t, r)
	got, err := DecodeReport(data, testNow)
	if err != nil {
		t.Fatalf("ownership unavailable round trip: %v", err)
	}
	if got.Reason != "ownership unavailable" || !bytes.Equal(encoded(t, got), data) {
		t.Fatal("failed report changed on round trip")
	}
	r.Reason = "missing ownership"
	if _, err := DecodeReport(encoded(t, r), testNow); err == nil {
		t.Error("accepted obsolete missing ownership reason")
	}
}
func TestScannerWireRejectsImpossibleTimestampOffsets(t *testing.T) {
	offsets := []struct {
		text  string
		shift time.Duration
	}{{"+00:60", time.Hour}, {"-00:60", -time.Hour}, {"+24:00", 24 * time.Hour}, {"-24:00", -24 * time.Hour}}
	inventory := InventorySnapshot{Server: "host", NodeID: "node1", ObservedAt: testNow, Pairs: []RunningPair{}}
	for _, offset := range offsets {
		t.Run("inventory/"+offset.text, func(t *testing.T) {
			var fields map[string]json.RawMessage
			json.Unmarshal(encoded(t, inventory), &fields)
			text := testNow.Add(offset.shift).Format("2006-01-02T15:04:05") + offset.text
			fields["observed_at"] = encoded(t, text)
			var got InventorySnapshot
			if err := json.Unmarshal(encoded(t, fields), &got); err == nil {
				t.Errorf("accepted inventory observed_at %q", text)
			}
		})
		for _, key := range []string{"slot", "finished", "next", "last_success"} {
			t.Run("report/"+key+"/"+offset.text, func(t *testing.T) {
				var fields map[string]json.RawMessage
				json.Unmarshal(encoded(t, report()), &fields)
				var original time.Time
				json.Unmarshal(fields[key], &original)
				text := original.Add(offset.shift).Format("2006-01-02T15:04:05") + offset.text
				fields[key] = encoded(t, text)
				data := encoded(t, fields)
				var got Report
				if err := json.Unmarshal(data, &got); err == nil {
					t.Errorf("accepted report %s %q", key, text)
				}
				if _, err := DecodeReport(data, testNow); err == nil {
					t.Errorf("DecodeReport accepted %s %q", key, text)
				}
			})
		}
	}
	for _, seconds := range []int{0, 23*3600 + 59*60, -23*3600 - 59*60} {
		t.Run(fmt.Sprintf("valid offset/%d", seconds), func(t *testing.T) {
			loc := time.FixedZone("", seconds)
			s := inventory
			s.ObservedAt = s.ObservedAt.In(loc)
			var got InventorySnapshot
			if err := json.Unmarshal(encoded(t, s), &got); err != nil {
				t.Fatal(err)
			}
			if err := ValidateInventory(got, testNow); err != nil {
				t.Fatal(err)
			}
			r := report()
			r.Slot = r.Slot.In(loc)
			r.Finished = r.Finished.In(loc)
			r.Next = r.Next.In(loc)
			r.LastSuccess = r.LastSuccess.In(loc)
			if _, err := DecodeReport(encoded(t, r), testNow); err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestReportRejectsInvalidUTF8Finding(t *testing.T) {
	r := report()
	r.Images = []Image{{ID: imageID(1), Owners: []Workload{workload()}, Findings: []Finding{{Advisory: "CVE-2026-1", Package: "lib", Installed: "1", Severity: "HIGH"}}}}
	good := encoded(t, r)
	if _, err := DecodeReport(good, testNow); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"package", "advisory"} {
		t.Run(field, func(t *testing.T) {
			marker := []byte(`"` + field + `":"`)
			if bytes.Count(good, marker) != 1 {
				t.Fatal("finding field is not unique in fixture")
			}
			bad := bytes.Replace(good, marker, append(bytes.Clone(marker), 0xff), 1)
			if _, err := DecodeReport(bad, testNow); err == nil {
				t.Errorf("accepted invalid raw UTF-8 in finding %s", field)
			}
		})
	}
}
