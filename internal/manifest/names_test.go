package manifest

import (
	"strings"
	"testing"
)

func TestServiceNameErrorNamesANameOver63Characters(t *testing.T) {
	m := Manifest{Project: "shop"}
	app := strings.Repeat("a", 63-len("shop-prod--web"))
	if got := m.ServiceNameError("prod", app, "web"); got != "" {
		t.Fatalf("63 characters: %q", got)
	}
	app += "a"
	name := m.ServiceName("prod", app, "web")
	want := "name " + name + " is longer than 63 characters; shorten the project, environment, app or role"
	if got := m.ServiceNameError("prod", app, "web"); got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestUnitServiceNames(t *testing.T) {
	m := Manifest{Project: "demo"}
	base := m.ServiceName("prod", "api", "web")
	for _, tc := range []struct {
		unit int
		want string
	}{
		{0, base},
		{1, base},
		{2, base + "-2"},
		{3, base + "-3"},
	} {
		if got := m.UnitServiceName("prod", "api", "web", tc.unit); got != tc.want {
			t.Errorf("UnitServiceName(unit=%d) = %q, want %q", tc.unit, got, tc.want)
		}
	}
}

func TestUnitNameClashIsRefused(t *testing.T) {
	intPtr := func(n int) *int { return &n }
	everyPer := func(n int) *Placement { return &Placement{EveryServer: true, PerServer: intPtr(n)} }

	t.Run("same app web and web-2", func(t *testing.T) {
		m := Manifest{Project: "demo", Apps: map[string]App{
			"api": {Kind: "image", Roles: map[string]Role{
				"web":   {Placement: everyPer(2)},
				"web-2": {},
			}},
		}}
		want := Problem{Path: "apps.api.roles.web-2", Message: "network name demo-prod-api-web-2 is shared by roles api/web and api/web-2"}
		if got := m.NetworkNameProblems("prod", nil, ""); len(got) != 1 || got[0] != want {
			t.Errorf("nil mode = %#v, want [%#v]", got, want)
		}
		if got := m.NetworkNameProblems("prod", func(app, role string) ([]string, bool) { return nil, true }, ""); len(got) != 1 || got[0] != want {
			t.Errorf("callback mode = %#v, want [%#v]", got, want)
		}
	})

	t.Run("other app api-web role 2", func(t *testing.T) {
		m := Manifest{Project: "demo", Apps: map[string]App{
			"api":     {Kind: "image", Roles: map[string]Role{"web": {Placement: everyPer(2)}}},
			"api-web": {Kind: "image", Roles: map[string]Role{"2": {}}},
		}}
		want := Problem{Path: "apps.api-web.roles.2", Message: "network name demo-prod-api-web-2 is shared by roles api/web and api-web/2"}
		if got := m.NetworkNameProblems("prod", nil, ""); len(got) != 1 || got[0] != want {
			t.Errorf("nil mode = %#v, want [%#v]", got, want)
		}
		if got := m.NetworkNameProblems("prod", func(app, role string) ([]string, bool) { return nil, true }, ""); len(got) != 1 || got[0] != want {
			t.Errorf("callback mode = %#v, want [%#v]", got, want)
		}
	})

	t.Run("unit 2 clashes with another app alias", func(t *testing.T) {
		m := Manifest{Project: "demo", Apps: map[string]App{
			"api":           {Kind: "image", Roles: map[string]Role{"web": {Placement: everyPer(2)}}},
			"demo-prod-api": {Kind: "image", Roles: map[string]Role{"web-2": {}}},
		}}
		want := Problem{Path: "apps.demo-prod-api.roles.web-2", Message: "network name demo-prod-api-web-2 is shared by roles api/web and demo-prod-api/web-2"}
		if got := m.NetworkNameProblems("prod", nil, ""); len(got) != 1 || got[0] != want {
			t.Errorf("nil mode = %#v, want [%#v]", got, want)
		}
		if got := m.NetworkNameProblems("prod", func(app, role string) ([]string, bool) { return nil, true }, ""); len(got) != 1 || got[0] != want {
			t.Errorf("callback mode = %#v, want [%#v]", got, want)
		}
	})

	t.Run("earlier alias clashes with later unit 2", func(t *testing.T) {
		m := Manifest{Project: "a", Apps: map[string]App{
			"a-prod-z": {Kind: "image", Roles: map[string]Role{"web-2": {}}},
			"z":        {Kind: "image", Roles: map[string]Role{"web": {Placement: everyPer(2)}}},
		}}
		want := Problem{Path: "apps.z.roles.web", Message: "network name a-prod-z-web-2 is shared by roles a-prod-z/web-2 and z/web"}
		if got := m.NetworkNameProblems("prod", nil, ""); len(got) != 1 || got[0] != want {
			t.Errorf("nil mode = %#v, want [%#v]", got, want)
		}
	})

	t.Run("per_server 1 gives no clash", func(t *testing.T) {
		m := Manifest{Project: "demo", Apps: map[string]App{
			"api": {Kind: "image", Roles: map[string]Role{
				"web":   {Placement: everyPer(1)},
				"web-2": {},
			}},
		}}
		if got := m.NetworkNameProblems("prod", nil, ""); len(got) != 0 {
			t.Errorf("nil mode = %#v, want none", got)
		}
		if got := m.NetworkNameProblems("prod", func(app, role string) ([]string, bool) { return nil, true }, ""); len(got) != 0 {
			t.Errorf("callback mode = %#v, want none", got)
		}
	})
}

func TestUnitNameLength(t *testing.T) {
	intPtr := func(n int) *int { return &n }
	// Build a role whose unit-1 ServiceName is exactly 62 characters ("demo-prod-<app>-web").
	app := strings.Repeat("a", 62-len("demo-prod--web"))
	m := Manifest{Project: "demo", Apps: map[string]App{
		app: {Kind: "image", Roles: map[string]Role{
			"web": {Placement: &Placement{EveryServer: true, PerServer: intPtr(1)}},
		}},
	}}
	if got := len(m.ServiceName("prod", app, "web")); got != 62 {
		t.Fatalf("unit-1 length = %d, want 62", got)
	}
	if got := m.ServiceNameError("prod", app, "web"); got != "" {
		t.Fatalf("per_server 1: %q, want empty", got)
	}
	m.Apps[app].Roles["web"] = Role{Placement: &Placement{EveryServer: true, PerServer: intPtr(2)}}
	wantName := m.ServiceName("prod", app, "web") + "-2"
	want := "name " + wantName + " is longer than 63 characters; shorten the project, environment, app or role"
	if got := m.ServiceNameError("prod", app, "web"); got != want {
		t.Fatalf("per_server 2: got %q, want %q", got, want)
	}
}
