package setup

import (
	"context"
	"errors"

	"kedgr/internal/trivy"
)

const defaultTrivyHour trivy.Hour = 2

// TrivyChoice captures the operator's scanner flags for one setup run.
type TrivyChoice struct {
	Enable  bool
	Disable bool
	Hour    *trivy.Hour
}

// ResolveTrivy determines the desired scanner configuration from the saved setting and CLI flags.
func ResolveTrivy(previous *trivy.Config, choice TrivyChoice) (*trivy.Config, error) {
	if choice.Enable && choice.Disable {
		return nil, errors.New("cannot combine --enable-trivy and --disable-trivy")
	}
	if choice.Hour != nil && !choice.Enable {
		return nil, errors.New("--trivy-hour requires --enable-trivy")
	}
	if choice.Hour != nil {
		if err := (trivy.Config{Hour: *choice.Hour}).Validate(); err != nil {
			return nil, err
		}
	}
	if previous != nil {
		if err := previous.Validate(); err != nil {
			return nil, err
		}
	}
	switch {
	case choice.Disable:
		return nil, nil
	case choice.Enable:
		if choice.Hour != nil {
			return &trivy.Config{Hour: *choice.Hour}, nil
		}
		if previous != nil {
			return &trivy.Config{Hour: previous.Hour}, nil
		}
		return &trivy.Config{Hour: defaultTrivyHour}, nil
	default:
		return cloneTrivyConfig(previous), nil
	}
}

func cloneTrivyConfig(cfg *trivy.Config) *trivy.Config {
	if cfg == nil {
		return nil
	}
	copy := *cfg
	return &copy
}

// TrivyConfig returns the resolved scanner configuration for this session, or nil when disabled or unresolved.
func (s *Session) TrivyConfig() *trivy.Config {
	if !s.trivyResolved {
		return nil
	}
	return cloneTrivyConfig(s.trivyConfig)
}

func (s *Session) resolveTrivy(ctx context.Context) (*trivy.Config, error) {
	if s.trivyResolved {
		return cloneTrivyConfig(s.trivyConfig), nil
	}
	if s.Opts.TrivyFromAgentGiven {
		if s.Opts.TrivyFromAgent != nil {
			if err := s.Opts.TrivyFromAgent.Validate(); err != nil {
				return nil, err
			}
		}
		s.trivyConfig = cloneTrivyConfig(s.Opts.TrivyFromAgent)
		s.trivyResolved = true
		return cloneTrivyConfig(s.trivyConfig), nil
	}
	var previous *trivy.Config
	if s.agentCfg != nil {
		previous = s.agentCfg.Cluster.Trivy
	} else {
		if !s.configRead {
			if _, err := s.loadConfig(ctx, true); err != nil {
				return nil, err
			}
		}
		if s.existing != nil {
			previous = s.existing.Cluster.Trivy
		}
	}
	resolved, err := ResolveTrivy(previous, s.Opts.Trivy)
	if err != nil {
		return nil, err
	}
	s.trivyConfig = resolved
	s.trivyResolved = true
	return cloneTrivyConfig(s.trivyConfig), nil
}
