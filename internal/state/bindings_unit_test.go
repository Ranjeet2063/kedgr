package state

import (
	"database/sql"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBindingsUpgradeKeepsRowsAsUnitOne(t *testing.T) {
	dir, keyFile := frozenState(t, "testdata/schema-v30.sql")
	ctx := t.Context()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(ctx, `INSERT INTO bindings VALUES('test','api','web','demo-test-api-web','svc-1'),('test','api','worker','demo-test-api-worker','svc-2')`)
	if closeErr := db.Close(); err != nil || closeErr != nil {
		t.Fatal(err, closeErr)
	}
	s, err := Open(dir, keyFile, "test")
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if v, err := s.SchemaVersion(ctx); err != nil || v != schemaVersion {
		t.Fatalf("schema = %d, %v, want %d", v, err, schemaVersion)
	}
	var leftover int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name='bindings_next'`).Scan(&leftover); err != nil || leftover != 0 {
		t.Fatalf("rebuild left %d tables, %v", leftover, err)
	}
	got, err := s.Bindings(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	want := []Binding{
		{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: "svc-1", Unit: 1},
		{App: "api", Role: "worker", Name: "demo-test-api-worker", ServiceID: "svc-2", Unit: 1},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("upgraded bindings = %+v, want %+v", got, want)
	}
}

func TestFinishStoresUnitsOfARole(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	op, _, err := s.Admit(ctx, Admission{RequestID: "units", ActorID: "a", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	var input, want []Binding
	for unit := 1; unit <= 10; unit++ {
		name := "demo-test-api-web"
		if unit > 1 {
			name = fmt.Sprintf("%s-%d", name, unit)
		}
		b := Binding{App: "api", Role: "web", Name: name, ServiceID: fmt.Sprintf("svc-%d", unit), Unit: unit}
		input = append(input, b)
		want = append(want, b)
	}
	input = append(input, Binding{App: "api", Role: "worker", Name: "demo-test-api-worker", ServiceID: "svc-w", Unit: 0})
	want = append(want, Binding{App: "api", Role: "worker", Name: "demo-test-api-worker", ServiceID: "svc-w", Unit: 1})

	// Negative unit is refused before writing and leaves the operation active.
	negErr := s.Finish(ctx, op.ID, Outcome{State: "succeeded", Release: &Release{
		App:      "api",
		Manifest: []byte(`{}`),
		Bindings: []Binding{{App: "api", Role: "web", Name: "demo-test-api-web", ServiceID: "svc-1", Unit: -1}},
	}})
	if negErr == nil || !strings.Contains(negErr.Error(), "invalid binding") {
		t.Fatalf("negative unit Finish error = %v, want invalid binding", negErr)
	}

	if err := s.Finish(ctx, op.ID, Outcome{State: "succeeded", Release: &Release{
		App:      "api",
		Manifest: []byte(`{}`),
		Bindings: input,
	}}); err != nil {
		t.Fatalf("Finish: %v", err)
	}
	gotBindings, err := s.Bindings(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotBindings, want) {
		t.Fatalf("Bindings = %+v, want %+v", gotBindings, want)
	}
	rel, err := s.Applied(ctx, "api")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(rel.Bindings, want) {
		t.Fatalf("Applied.Bindings = %+v, want %+v", rel.Bindings, want)
	}
}

func TestFinishRefusesTwoBindingsOfOneUnit(t *testing.T) {
	for _, tc := range []struct {
		name         string
		unitA, unitB int
	}{
		{"duplicate unit 2", 2, 2},
		{"unit 0 and unit 1", 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := testStore(t)
			ctx := t.Context()
			op, _, err := s.Admit(ctx, Admission{RequestID: "dup-" + tc.name, ActorID: "a", Kind: "deploy", App: "api", PublicRequest: []byte(`{}`)})
			if err != nil {
				t.Fatal(err)
			}
			err = s.Finish(ctx, op.ID, Outcome{State: "succeeded", Release: &Release{
				App:      "api",
				Manifest: []byte(`{}`),
				Bindings: []Binding{
					{App: "api", Role: "web", Name: "demo-test-api-web-a", ServiceID: "svc-a", Unit: tc.unitA},
					{App: "api", Role: "web", Name: "demo-test-api-web-b", ServiceID: "svc-b", Unit: tc.unitB},
				},
			}})
			if err == nil {
				t.Fatal("Finish accepted two bindings of the same unit")
			}
			active, err := s.Active(ctx)
			if err != nil || active.ID != op.ID {
				t.Fatalf("Active after failed Finish = %+v, %v, want %s", active, err, op.ID)
			}
		})
	}
}
