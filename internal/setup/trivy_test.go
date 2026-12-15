package setup

import (
	"testing"

	"kedgr/internal/trivy"
)

func ptrHour(h trivy.Hour) *trivy.Hour { return &h }

func TestResolveTrivy(t *testing.T) {
	tests := []struct {
		name     string
		previous *trivy.Config
		choice   TrivyChoice
		want     *trivy.Config
		wantErr  bool
	}{
		{name: "no flags disabled", previous: nil, choice: TrivyChoice{}, want: nil},
		{name: "no flags preserves saved hour", previous: &trivy.Config{Hour: 5}, choice: TrivyChoice{}, want: &trivy.Config{Hour: 5}},
		{name: "no flags preserves midnight", previous: &trivy.Config{Hour: 0}, choice: TrivyChoice{}, want: &trivy.Config{Hour: 0}},
		{name: "first enable defaults to 2", previous: nil, choice: TrivyChoice{Enable: true}, want: &trivy.Config{Hour: 2}},
		{name: "enable preserves saved hour", previous: &trivy.Config{Hour: 7}, choice: TrivyChoice{Enable: true}, want: &trivy.Config{Hour: 7}},
		{name: "enable preserves saved midnight", previous: &trivy.Config{Hour: 0}, choice: TrivyChoice{Enable: true}, want: &trivy.Config{Hour: 0}},
		{name: "enable with explicit hour 0", previous: nil, choice: TrivyChoice{Enable: true, Hour: ptrHour(0)}, want: &trivy.Config{Hour: 0}},
		{name: "enable with explicit hour 23", previous: &trivy.Config{Hour: 2}, choice: TrivyChoice{Enable: true, Hour: ptrHour(23)}, want: &trivy.Config{Hour: 23}},
		{name: "disable clears saved config", previous: &trivy.Config{Hour: 2}, choice: TrivyChoice{Disable: true}, want: nil},
		{name: "disable when already disabled", previous: nil, choice: TrivyChoice{Disable: true}, want: nil},
		{name: "enable and disable conflict", choice: TrivyChoice{Enable: true, Disable: true}, wantErr: true},
		{name: "hour without enable", choice: TrivyChoice{Hour: ptrHour(2)}, wantErr: true},
		{name: "hour with disable", choice: TrivyChoice{Disable: true, Hour: ptrHour(2)}, wantErr: true},
		{name: "invalid hour in choice", choice: TrivyChoice{Enable: true, Hour: ptrHour(24)}, wantErr: true},
		{name: "invalid hour in previous", previous: &trivy.Config{Hour: 24}, choice: TrivyChoice{}, wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ResolveTrivy(tc.previous, tc.choice)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("got %+v, want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tc.want == nil {
				if got != nil {
					t.Fatalf("got %+v, want nil", got)
				}
				return
			}
			if got == nil || got.Hour != tc.want.Hour {
				t.Fatalf("got %+v, want %+v", got, tc.want)
			}
			if tc.previous != nil && got == tc.previous {
				t.Fatal("returned alias of previous config")
			}
		})
	}
}
