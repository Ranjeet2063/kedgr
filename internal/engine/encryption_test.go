package engine

import (
	"context"
	"net/http"
	"testing"
)

func TestOverlayEncryption(t *testing.T) {
	for _, tc := range []struct {
		name    string
		options map[string]string
		want    Encryption
	}{
		{"encrypted empty value", map[string]string{"encrypted": ""}, Encrypted},
		{"encrypted with vxlan id", map[string]string{
			"encrypted": "",
			"com.docker.network.driver.overlay.vxlanid_list": "4113",
		}, Encrypted},
		{"plain overlay", map[string]string{
			"com.docker.network.driver.overlay.vxlanid_list": "4115",
		}, NotEncrypted},
		{"nil options", nil, EncryptionUnknown},
		{"empty options", map[string]string{}, EncryptionUnknown},
		{"mtu only", map[string]string{"com.docker.network.driver.mtu": "1400"}, EncryptionUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := OverlayEncryption(tc.options); got != tc.want {
				t.Fatalf("OverlayEncryption(%v) = %v, want %v", tc.options, got, tc.want)
			}
		})
	}
}

func TestInspectNetworkKeepsTheOptions(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       map[string]string
	}{
		{
			"encrypted options",
			`{"Id":"n1","Name":"lab-net","Driver":"overlay","Scope":"swarm","Attachable":true,"Options":{"encrypted":"","com.docker.network.driver.overlay.vxlanid_list":"4113"}}`,
			map[string]string{
				"encrypted": "",
				"com.docker.network.driver.overlay.vxlanid_list": "4113",
			},
		},
		{
			"null options",
			`{"Id":"n1","Name":"lab-net","Driver":"overlay","Scope":"swarm","Attachable":true,"Options":null}`,
			nil,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := fakeEngine(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path != "/v1.44/networks/lab-net" {
					return response(404, `{}`), nil
				}
				return response(200, tc.body), nil
			})
			got, err := e.InspectNetwork(context.Background(), "lab-net")
			if err != nil {
				t.Fatalf("InspectNetwork: %v", err)
			}
			if len(got.Options) != len(tc.want) {
				t.Fatalf("Options = %#v, want %#v", got.Options, tc.want)
			}
			for k, v := range tc.want {
				if got.Options[k] != v {
					t.Fatalf("Options[%q] = %q, want %q (all %#v)", k, got.Options[k], v, got.Options)
				}
			}
			if tc.want == nil && got.Options != nil {
				t.Fatalf("Options = %#v, want nil", got.Options)
			}
		})
	}
}
