package state

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"kedgr/internal/trivy"
)

func trivyCheckpointSQL(t *testing.T, db *sql.DB) string {
	t.Helper()
	var q string
	if err := db.QueryRowContext(t.Context(), `SELECT sql FROM sqlite_master WHERE type='table' AND name='trivy_checkpoint'`).Scan(&q); err != nil {
		t.Fatalf("trivy_checkpoint table: %v", err)
	}
	return q
}

func checkTrivyCheckpointRows(t *testing.T, db *sql.DB) {
	t.Helper()
	ctx := t.Context()
	try := func(id any, payload any) error {
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback() //nolint:errcheck // The insert's error is the result; nothing is kept.
		_, err = tx.ExecContext(ctx, `INSERT INTO trivy_checkpoint(id, payload) VALUES(?, ?)`, id, payload)
		return err
	}
	if err := try("cluster", []byte(`{"version":1}`)); err != nil {
		t.Fatalf("legal row: %v", err)
	}
	for name, tc := range map[string]struct {
		id      any
		payload any
		isCheck bool
	}{
		"empty key":         {"", []byte(`{}`), true},
		"other key":         {"other", []byte(`{}`), true},
		"nul key":           {"cluster\x00", []byte(`{}`), true},
		"integer key":       {int64(1), []byte(`{}`), true},
		"null key":          {nil, []byte(`{}`), false},
		"empty payload":     {"cluster", []byte{}, true},
		"text payload":      {"cluster", `{}`, true},
		"null payload":      {"cluster", nil, false},
		"oversized payload": {"cluster", bytes.Repeat([]byte("a"), trivy.MaxCheckpointBytes+1), true},
	} {
		err := try(tc.id, tc.payload)
		if err == nil {
			t.Errorf("%s: accepted invalid row", name)
			continue
		}
		if tc.isCheck && !isCheckFailure(err) {
			t.Errorf("%s: error %v, want a CHECK constraint failure", name, err)
		}
	}
}

func TestSchema32AddsTrivyCheckpointToV31(t *testing.T) {
	dir, keyFile := frozenState(t, "testdata/schema-v31.sql")
	ctx := t.Context()
	db, err := sql.Open("sqlite", filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	var version, existing int
	if err := db.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&version); err != nil || version != 31 {
		db.Close()
		t.Fatalf("fixture schema = %d, error %v, want 31", version, err)
	}
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type='table' AND name='trivy_checkpoint'`).Scan(&existing); err != nil || existing != 0 {
		db.Close()
		t.Fatalf("fixture has %d trivy_checkpoint tables, error %v, want 0", existing, err)
	}
	// Seed a persisted check with notification and incident state so the upgrade proves they survive untouched.
	since := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC).UnixMilli()
	notified := time.Date(2026, 12, 10, 12, 5, 0, 0, time.UTC).UnixMilli()
	if _, err := db.ExecContext(ctx, `INSERT INTO checks(environment,name,state,detail,since,notified_state,notified,incident_state,incident_started,incident_delivered,summary_state,summary_started,summary_ended,summary_count)
		VALUES('cluster','disk:/','warning','disk high',?, 'warning',?, 'warning',?,1,'',0,0,0)`,
		since, notified, since); err != nil {
		db.Close()
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	s, err := Open(dir, keyFile, ClusterEnvironment)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if got, err := s.SchemaVersion(ctx); err != nil || got != schemaVersion || got < 32 {
		t.Fatalf("schema = %d, error %v, want %d (>=32)", got, err, schemaVersion)
	}

	rows, err := s.db.QueryContext(ctx, `SELECT name,type,"notnull",pk FROM pragma_table_info('trivy_checkpoint') ORDER BY cid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var columns []string
	for rows.Next() {
		var name, typ string
		var notNull, pk int
		if err := rows.Scan(&name, &typ, &notNull, &pk); err != nil {
			t.Fatal(err)
		}
		columns = append(columns, fmt.Sprintf("%s,%s,%d,%d", name, typ, notNull, pk))
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	wantCols := []string{"id,TEXT,1,1", "payload,BLOB,1,0"}
	if !slices.Equal(columns, wantCols) {
		t.Fatalf("trivy_checkpoint columns %q, want %q", columns, wantCols)
	}

	fresh, _, _ := testStoreWithSchema(t, ClusterEnvironment, true)
	if got, want := trivyCheckpointSQL(t, s.db), trivyCheckpointSQL(t, fresh.db); got != want {
		t.Fatalf("upgraded trivy_checkpoint table\n%s\nfresh\n%s", got, want)
	}
	checkTrivyCheckpointRows(t, s.db)

	checks, err := s.Checks(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(checks) != 1 || checks[0].Name != "disk:/" || checks[0].State != "warning" ||
		checks[0].Detail != "disk high" || checks[0].NotifiedState != "warning" ||
		!checks[0].Since.Equal(time.UnixMilli(since)) || !checks[0].Notified.Equal(time.UnixMilli(notified)) ||
		checks[0].Incident.State != "warning" || !checks[0].Incident.Delivered {
		t.Fatalf("existing checks after upgrade = %+v", checks)
	}
}

func TestTrivyCheckpointFreshStoreAndRoundTrip(t *testing.T) {
	ctx := t.Context()

	fresh, _, _ := testStoreWithSchema(t, ClusterEnvironment, true)
	if v, err := fresh.SchemaVersion(ctx); err != nil || v != schemaVersion || v < 32 {
		t.Fatalf("fresh schema = %d, %v, want %d (>=32)", v, err, schemaVersion)
	}
	checkTrivyCheckpointRows(t, fresh.db)

	s := clusterStore(t)

	// Absent checkpoint returns sql.ErrNoRows.
	if got, err := s.TrivyCheckpoint(ctx); !errors.Is(err, sql.ErrNoRows) || got != nil {
		t.Fatalf("absent TrivyCheckpoint = %q, %v, want nil, sql.ErrNoRows", got, err)
	}
	// Deleting an absent checkpoint is idempotent.
	if err := s.DeleteTrivyCheckpoint(ctx); err != nil {
		t.Fatalf("DeleteTrivyCheckpoint absent: %v", err)
	}

	// Empty and over-limit payloads are refused before writing.
	if err := s.PutTrivyCheckpoint(ctx, nil); err == nil {
		t.Fatal("PutTrivyCheckpoint accepted nil payload")
	}
	if err := s.PutTrivyCheckpoint(ctx, []byte{}); err == nil {
		t.Fatal("PutTrivyCheckpoint accepted empty payload")
	}
	if err := s.PutTrivyCheckpoint(ctx, bytes.Repeat([]byte("x"), trivy.MaxCheckpointBytes+1)); err == nil {
		t.Fatal("PutTrivyCheckpoint accepted oversized payload")
	}

	// Round-trip write, overwrite and delete.
	first := []byte(`{"version":1,"contributions":[],"assessments":[],"coverage":[]}`)
	if err := s.PutTrivyCheckpoint(ctx, first); err != nil {
		t.Fatalf("PutTrivyCheckpoint first: %v", err)
	}
	got, err := s.TrivyCheckpoint(ctx)
	if err != nil || !bytes.Equal(got, first) {
		t.Fatalf("TrivyCheckpoint first = %q, %v, want %q", got, err, first)
	}

	second := []byte(`{"version":1,"contributions":[],"assessments":[],"coverage":[{"server":"box"}]}`)
	if err := s.PutTrivyCheckpoint(ctx, second); err != nil {
		t.Fatalf("PutTrivyCheckpoint second: %v", err)
	}
	got, err = s.TrivyCheckpoint(ctx)
	if err != nil || !bytes.Equal(got, second) {
		t.Fatalf("TrivyCheckpoint second = %q, %v, want %q", got, err, second)
	}
	var count int
	if err := s.db.QueryRowContext(ctx, `SELECT count(*) FROM trivy_checkpoint`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("trivy_checkpoint row count = %d, %v, want 1", count, err)
	}

	if err := s.DeleteTrivyCheckpoint(ctx); err != nil {
		t.Fatalf("DeleteTrivyCheckpoint: %v", err)
	}
	if got, err := s.TrivyCheckpoint(ctx); !errors.Is(err, sql.ErrNoRows) || got != nil {
		t.Fatalf("TrivyCheckpoint after delete = %q, %v, want nil, sql.ErrNoRows", got, err)
	}

	// Cluster-only ownership: an environment store, a cluster-named store owned by another project,
	// and an unclaimed store cannot read, write or delete checkpoints.
	envStore, _, _ := testStore(t)
	if err := envStore.Claim(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	otherCluster, _, _ := testStoreEnv(t, ClusterEnvironment)
	if err := otherCluster.Claim(ctx, "alpha"); err != nil {
		t.Fatal(err)
	}
	unclaimed, _, _ := testStoreEnv(t, ClusterEnvironment)

	for name, bad := range map[string]*Store{
		"env store":     envStore,
		"alpha/cluster": otherCluster,
		"unclaimed":     unclaimed,
	} {
		if err := bad.PutTrivyCheckpoint(ctx, first); err == nil {
			t.Errorf("%s: PutTrivyCheckpoint succeeded, want refusal", name)
		}
		if _, err := bad.TrivyCheckpoint(ctx); err == nil {
			t.Errorf("%s: TrivyCheckpoint succeeded, want refusal", name)
		}
		if err := bad.DeleteTrivyCheckpoint(ctx); err == nil {
			t.Errorf("%s: DeleteTrivyCheckpoint succeeded, want refusal", name)
		}
	}
	var ownerErr *OwnerError
	if err := otherCluster.PutTrivyCheckpoint(ctx, first); !errors.As(err, &ownerErr) {
		t.Errorf("alpha/cluster PutTrivyCheckpoint = %v, want *OwnerError", err)
	}
	if err := unclaimed.PutTrivyCheckpoint(ctx, first); !errors.Is(err, ErrNoOwner) {
		t.Errorf("unclaimed PutTrivyCheckpoint = %v, want ErrNoOwner", err)
	}
}
