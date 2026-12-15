package agent

import (
	"context"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"kedgr/internal/monitor"
	"kedgr/internal/state"
	"kedgr/internal/trivy"
)

func (w *Monitoring) vulnerabilityChecks(ctx context.Context) ([]monitor.Check, error) {
	out := []monitor.Check{}
	if w.trivySnapshot == nil {
		return out, nil
	}
	stored, err := w.store.Checks(ctx)
	if err != nil {
		return nil, err
	}
	cp := w.trivySnapshot()
	workloads := map[string]trivy.Workload{}
	for _, a := range cp.Assessments {
		if a.Workload.Project == w.cfg.Project && a.Workload.Environment == w.cfg.Environment {
			workloads["vulnerabilities:"+a.Workload.Name()] = a.Workload
		}
	}
	previous := map[string]state.CheckState{}
	for _, row := range stored {
		if !strings.HasPrefix(row.Name, "vulnerabilities:") {
			continue
		}
		previous[row.Name] = row
		if _, exists := workloads[row.Name]; !exists && !trivyCoverageComplete(cp) {
			workloads[row.Name] = trivy.Workload{}
		}
	}
	for name, workload := range workloads {
		prior := previous[name]
		out = append(out, monitor.NewFunc(name, time.Minute, 1, func(context.Context) monitor.Result {
			latest := w.trivySnapshot()
			for _, a := range latest.Assessments {
				if a.Workload != workload {
					continue
				}
				if !trivyCoverageComplete(latest) {
					a.Complete = false
				}
				result := vulnerabilityResult(a)
				if result.State != monitor.Unknown {
					return result
				}
				break
			}
			if prior.State == monitor.Warning || prior.State == monitor.Critical {
				detail := prior.Detail
				if !strings.Contains(detail, "coverage incomplete") {
					detail += "; coverage incomplete"
				}
				return monitor.Result{State: prior.State, Detail: trivyCheckDetail(detail)}
			}
			return monitor.Result{State: monitor.Unknown, Detail: "coverage incomplete; awaiting scan"}
		}))
	}
	slices.SortFunc(out, func(a, b monitor.Check) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

func trivyCoverageComplete(cp trivy.Checkpoint) bool {
	if len(cp.Coverage) == 0 {
		return false
	}
	for _, cov := range cp.Coverage {
		if cov.Status != trivy.Succeeded || (!cov.Next.IsZero() && trivy.Now().After(cov.Next.Add(trivy.RunBudget))) {
			return false
		}
	}
	return true
}

func vulnerabilityResult(a trivy.Assessment) monitor.Result {
	detail := trivy.Detail(a.Findings, !a.Complete)
	if a.Retained != nil {
		ids := make([]string, 0, len(a.Retained.ImageIDs))
		for _, id := range a.Retained.ImageIDs {
			ids = append(ids, trivyImagePrefix(id))
		}
		detail = "previous image " + strings.Join(ids, ", ") + " incident still open"
		if len(a.PendingIDs) > 0 {
			pending := make([]string, 0, len(a.PendingIDs))
			for _, id := range a.PendingIDs {
				pending = append(pending, trivyImagePrefix(id))
			}
			detail += "; replacement " + strings.Join(pending, ", ") + " awaiting scan"
		}
		detail += "; " + trivy.Detail(a.Findings, true)
	}
	return monitor.Result{State: a.Severity(), Detail: trivyCheckDetail(detail)}
}

func trivyImagePrefix(id string) string {
	hex, ok := strings.CutPrefix(id, "sha256:")
	if !ok || len(hex) != 64 || strings.Trim(hex, "0123456789abcdef") != "" {
		return "unknown"
	}
	return hex[:12]
}

func trivyCheckDetail(detail string) string {
	detail = cleanText(detail, trivy.MaxDetailBytes)
	if len(detail) <= trivy.MaxDetailBytes {
		return detail
	}
	cut := trivy.MaxDetailBytes - 3
	for cut > 0 && !utf8.RuneStart(detail[cut]) {
		cut--
	}
	return detail[:cut] + "..."
}
