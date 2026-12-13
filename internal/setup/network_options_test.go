package setup

import (
	"reflect"
	"testing"

	"kedgr/internal/engine"
)

func TestParseFactsNetworkOptions(t *testing.T) {
	for _, tc := range []struct {
		name, raw string
		want      map[string]string
	}{
		{"encrypted", `{"encrypted":"","other":"back\\slash"}`, map[string]string{"encrypted": "", "other": `back\slash`}},
		{"empty object", `{}`, map[string]string{}},
		{"null", `null`, nil}, {"empty", ``, nil}, {"array", `[]`, nil},
		{"string", `"bad"`, nil}, {"number", `{"encrypted":1}`, nil},
		{"null value", `{"encrypted":null}`, nil}, {"trailing", `{} {}`, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := ParseFacts("network_options=" + tc.raw)
			if !reflect.DeepEqual(f.NetworkOptions, tc.want) {
				t.Fatalf("options=%#v want %#v", f.NetworkOptions, tc.want)
			}
			if f.NetworkEncryption() != engine.OverlayEncryption(tc.want) {
				t.Fatalf("encryption=%v", f.NetworkEncryption())
			}
		})
	}
}

func TestEncryptedUnderlayBudget(t *testing.T) {
	for _, tc := range []struct {
		raw     string
		present bool
		want    int
	}{
		{"", false, 1500}, {"9000", true, 9000}, {"0", true, 0}, {"-1", true, 0}, {"abc", true, 0}, {"", true, 0},
	} {
		t.Run(tc.raw+map[bool]string{true: " present", false: " absent"}[tc.present], func(t *testing.T) {
			options := map[string]string{}
			if tc.present {
				options["com.docker.network.driver.mtu"] = tc.raw
			}
			got, err := encryptedUnderlayBudget(options)
			if got != tc.want || (err != nil) != (tc.want == 0) {
				t.Fatalf("budget=%d err=%v want %d", got, err, tc.want)
			}
		})
	}
}
