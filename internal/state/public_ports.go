package state

import (
	"context"
	"errors"
)

var (
	errAcceptedPortsClusterOnly = errors.New("only the cluster state stores accepted public ports")
	errInvalidAcceptedPorts     = errors.New("invalid accepted public ports")
)

// AcceptedPublicPorts returns the exposure keys accepted on this agent's server, an empty map when none is. Only the
// cluster store may read them.
func (s *Store) AcceptedPublicPorts(ctx context.Context) (map[string]bool, error) {
	if s.env != ClusterEnvironment {
		return nil, errAcceptedPortsClusterOnly
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if err := checkOwner(ctx, tx, ClusterProject, ClusterEnvironment); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT exposure FROM accepted_public_ports`)
	if err != nil {
		return nil, s.closed(err)
	}
	defer rows.Close()
	accepted := map[string]bool{}
	for rows.Next() {
		var exposure string
		if err := rows.Scan(&exposure); err != nil {
			return nil, s.closed(err)
		}
		accepted[exposure] = true
	}
	if err := rows.Err(); err != nil {
		return nil, s.closed(err)
	}
	return accepted, nil
}

// ReplaceAcceptedPublicPorts replaces the whole accepted set with keys in one transaction: a failure keeps the old set,
// and no keys clears it. Each key must be non-empty and given once. Only the cluster store may write them.
func (s *Store) ReplaceAcceptedPublicPorts(ctx context.Context, keys []string) error {
	if s.env != ClusterEnvironment {
		return errAcceptedPortsClusterOnly
	}
	if !distinctKeys(keys) {
		return errInvalidAcceptedPorts
	}
	tx, err := s.begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := checkOwner(ctx, tx, ClusterProject, ClusterEnvironment); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM accepted_public_ports`); err != nil {
		return s.closed(err)
	}
	for _, k := range keys {
		if _, err := tx.ExecContext(ctx, `INSERT INTO accepted_public_ports(exposure) VALUES(?)`, k); err != nil {
			return s.closed(err)
		}
	}
	return s.closed(tx.Commit())
}
