package monitor

import (
	"fmt"
	"slices"
	"strings"

	"kedgr/internal/state"
)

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

// findingAlert tells only the findings added to a delivered incident of check name, under the subject its other alerts
// use. The stored detail is left for reminders.
func (m *Monitor) findingAlert(name string, c state.CheckState, added []Finding) Alert {
	a := m.alertOf(name, c, false, false)
	lines := make([]string, len(added))
	for i, f := range added {
		lines[i] = f.Text
	}
	a.Detail = truncate(strings.Join(lines, ", "), maxMessage)
	icon, form := "🟠", "new finding"
	if c.State == Critical {
		icon = "🔴"
	}
	if len(added) > 1 {
		form = "new findings"
	}
	a.Text = truncate(fmt.Sprintf("%s %s: %s %s: %s", icon, form, a.Subject(), a.Name, a.Detail), maxMessage)
	return a
}
