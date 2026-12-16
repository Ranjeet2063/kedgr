package monitor

import "slices"

// Finding identifies a condition independently of its display text.
type Finding struct {
	Key  string
	Text string
}

type findingChange struct {
	retained []string
	current  []string
	added    []Finding
}

// compareFindings preserves absent keys until an inventory establishes their absence.
func compareFindings(delivered []string, res Result) findingChange {
	observed := make(map[string]bool, len(res.Findings))
	for _, f := range res.Findings {
		observed[f.Key] = true
	}
	retained := make(map[string]bool, len(delivered))
	for _, key := range delivered {
		if res.Findings == nil || res.FindingsIncomplete || observed[key] {
			retained[key] = true
		}
	}
	var change findingChange
	for key := range retained {
		change.retained = append(change.retained, key)
	}
	slices.Sort(change.retained)
	change.current = append([]string(nil), change.retained...)
	for _, f := range res.Findings {
		if !retained[f.Key] {
			change.added = append(change.added, f)
			change.current = append(change.current, f.Key)
			retained[f.Key] = true
		}
	}
	slices.Sort(change.current)
	return change
}
