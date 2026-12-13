package tui

import (
	"strings"
	"testing"

	"kedgr/internal/api"

	"github.com/charmbracelet/x/ansi"
)

func TestDetailMarksEveryServerRoles(t *testing.T) {
	app := api.App{
		Ref: api.AppRef{Kind: "image", Name: "api"},
		Roles: []api.Role{
			{
				Name:        "web",
				DockerName:  "demo-prod-api-web",
				Desired:     u64(2),
				Running:     2,
				EveryServer: true,
				Replicas: []api.Replica{
					{State: "running", Health: "healthy", Image: digestA, Server: "a2"},
					{State: "running", Health: "healthy", Image: digestA, Server: "a3"},
				},
			},
			{
				Name:       "worker",
				DockerName: "demo-prod-api-worker",
				Desired:    u64(2),
				Running:    2,
				Replicas: []api.Replica{
					{State: "running", Health: "healthy", Image: digestA, Server: "a2"},
					{State: "running", Health: "healthy", Image: digestA, Server: "a3"},
				},
			},
		},
	}
	rendered := ansi.Strip(newDetail(app).content(newStyles(newPalette(true)), testNow, 100))
	var webLine, workerLine string
	for _, line := range strings.Split(rendered, "\n") {
		trimmed := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(trimmed, "web "):
			webLine = trimmed
		case strings.HasPrefix(trimmed, "worker "):
			workerLine = trimmed
		}
	}
	if !strings.Contains(webLine, "2/2 running, one per server") {
		t.Errorf("global role line = %q, want %q\nfull:\n%s", webLine, "2/2 running, one per server", rendered)
	}
	if !strings.Contains(workerLine, "2/2 running") || strings.Contains(workerLine, "one per server") {
		t.Errorf("replicated role line = %q, want plain 2/2 running without one per server\nfull:\n%s", workerLine, rendered)
	}
}

func TestDetailShowsPerServer(t *testing.T) {
	app := api.App{
		Ref: api.AppRef{Kind: "image", Name: "api"},
		Roles: []api.Role{
			{
				Name:        "web",
				DockerName:  "demo-prod-api-web",
				Desired:     u64(4),
				Running:     4,
				EveryServer: true,
				PerServer:   2,
				Replicas: []api.Replica{
					{State: "running", Health: "healthy", Image: digestA, Server: "a2"},
					{State: "running", Health: "healthy", Image: digestA, Server: "a3"},
					{State: "running", Health: "healthy", Image: digestA, Server: "a2"},
					{State: "running", Health: "healthy", Image: digestA, Server: "a3"},
				},
			},
			{
				Name:        "short",
				DockerName:  "demo-prod-api-short",
				Desired:     u64(4),
				Running:     2,
				EveryServer: true,
				PerServer:   2,
				Replicas: []api.Replica{
					{State: "running", Health: "healthy", Image: digestA, Server: "a2"},
					{State: "running", Health: "healthy", Image: digestA, Server: "a3"},
				},
			},
			{
				Name:        "single",
				DockerName:  "demo-prod-api-single",
				Desired:     u64(2),
				Running:     2,
				EveryServer: true,
				Replicas: []api.Replica{
					{State: "running", Health: "healthy", Image: digestA, Server: "a2"},
					{State: "running", Health: "healthy", Image: digestA, Server: "a3"},
				},
			},
		},
	}
	rendered := ansi.Strip(newDetail(app).content(newStyles(newPalette(true)), testNow, 100))
	lines := map[string]string{}
	for _, line := range strings.Split(rendered, "\n") {
		trimmed := strings.TrimSpace(line)
		for _, name := range []string{"web", "short", "single"} {
			if strings.HasPrefix(trimmed, name+" ") {
				lines[name] = trimmed
			}
		}
	}
	if !strings.Contains(lines["web"], "4/4 running, 2 per server") {
		t.Errorf("web role line = %q, want %q\nfull:\n%s", lines["web"], "4/4 running, 2 per server", rendered)
	}
	if !strings.Contains(lines["short"], "2/4 running, 2 per server") {
		t.Errorf("short role line = %q, want %q\nfull:\n%s", lines["short"], "2/4 running, 2 per server", rendered)
	}
	if !strings.Contains(lines["single"], "2/2 running, one per server") {
		t.Errorf("single role line = %q, want %q\nfull:\n%s", lines["single"], "2/2 running, one per server", rendered)
	}
}
