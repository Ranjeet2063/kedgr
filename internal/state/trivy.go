package state

import (
	"context"
	"errors"
	"slices"

	"kedgr/internal/trivy"
)

const trivyCheckpointID = "cluster"

var (
	errTrivyClusterOnly       = errors.New("only the cluster state stores Trivy checkpoints")
	errInvalidTrivyCheckpoint = errors.New("invalid trivy checkpoint")
)

// TrivyCheckpoint returns the cluster store's persisted Trivy assessment
// checkpoint payload, or sql.ErrNoRows when none is stored. Only the cluster
// store may read it.
func (s *Store) TrivyCheckpoint(ctx context.Context) ([]byte, error) {
	if s.env != ClusterEnvironment {
		return nil, errTrivyClusterOnly
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := checkOwner(ctx, tx, ClusterProject, ClusterEnvironment); err != nil {
		return nil, err
	}
	var payload []byte
	err = tx.QueryRowContext(ctx, `SELECT payload FROM trivy_checkpoint WHERE id=?`, trivyCheckpointID).Scan(&payload)
	if err != nil {
		return nil, s.closed(err)
	}
	if len(payload) == 0 || len(payload) > trivy.MaxCheckpointBytes {
		return nil, errInvalidTrivyCheckpoint
	}
	return slices.Clone(payload), nil
}

// PutTrivyCheckpoint atomically replaces the cluster store's singleton Trivy
// assessment checkpoint payload. Only the cluster store may write it.
func (s *Store) PutTrivyCheckpoint(ctx context.Context, data []byte) error {
	if s.env != ClusterEnvironment {
		return errTrivyClusterOnly
	}
	if len(data) == 0 || len(data) > trivy.MaxCheckpointBytes {
		return errInvalidTrivyCheckpoint
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkOwner(ctx, tx, ClusterProject, ClusterEnvironment); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO trivy_checkpoint(id, payload) VALUES(?, ?)
		ON CONFLICT(id) DO UPDATE SET payload=excluded.payload`, trivyCheckpointID, data); err != nil {
		return s.closed(err)
	}
	return s.closed(tx.Commit())
}

// DeleteTrivyCheckpoint removes the cluster store's singleton Trivy assessment
// checkpoint if present. Only the cluster store may delete it.
func (s *Store) DeleteTrivyCheckpoint(ctx context.Context) error {
	if s.env != ClusterEnvironment {
		return errTrivyClusterOnly
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkOwner(ctx, tx, ClusterProject, ClusterEnvironment); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM trivy_checkpoint WHERE id=?`, trivyCheckpointID); err != nil {
		return s.closed(err)
	}
	return s.closed(tx.Commit())
}
