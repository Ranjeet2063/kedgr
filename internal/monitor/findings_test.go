package monitor

import (
	"reflect"
	"testing"
)

func TestFindingDifferenceUsesKeys(t *testing.T) {
	delivered := []string{"b", "a", "a"}
	res := Result{Findings: []Finding{{"b", "renamed"}, {"d", "fourth"}, {"a", "also renamed"}, {"c", "third"}, {"d", "duplicate"}}}
	got := compareFindings(delivered, res)
	if !reflect.DeepEqual(got.retained, []string{"a", "b"}) || !reflect.DeepEqual(got.current, []string{"a", "b", "c", "d"}) || !reflect.DeepEqual(got.added, []Finding{{"d", "fourth"}, {"c", "third"}}) {
		t.Fatalf("difference: %+v", got)
	}
	got.current[0] = "changed"
	if !reflect.DeepEqual(delivered, []string{"b", "a", "a"}) || res.Findings[0].Key != "b" {
		t.Fatal("difference changed its input")
	}
}

func TestFindingDifferenceForgetsAbsentKeys(t *testing.T) {
	for _, partial := range []bool{false, true} {
		res := Result{Findings: []Finding{{"a", "A"}}, FindingsIncomplete: partial}
		want := []string{"a"}
		if partial {
			want = []string{"a", "b"}
		}
		got := compareFindings([]string{"b", "a"}, res)
		if !reflect.DeepEqual(got.retained, want) || !reflect.DeepEqual(got.current, want) || len(got.added) != 0 {
			t.Errorf("partial=%v: %+v, want %v", partial, got, want)
		}
	}
	for _, res := range []Result{{}, {Findings: []Finding{}}, {FindingsIncomplete: true}} {
		got := compareFindings([]string{"a"}, res)
		want := 1
		if res.Findings != nil {
			want = 0
		}
		if len(got.retained) != want || len(got.current) != want {
			t.Errorf("empty inventory %+v: %+v", res, got)
		}
	}
}
