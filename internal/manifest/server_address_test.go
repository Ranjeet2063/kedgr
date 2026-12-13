package manifest

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestServerAddress(t *testing.T) {
	base := func(address string) string {
		return fmt.Sprintf(`{
 "project":"demo","network":"demo",
 "servers":{"pg":{"ssh":"ops@10.0.0.5","address":%q}},
 "apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}}}
}`, address)
	}
	for _, ok := range []string{"10.0.0.5", "fd00::5"} {
		if _, err := DecodeJSON([]byte(base(ok))); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	want := `servers.pg.address: use one IP address of the server, such as 10.0.0.5`
	for _, bad := range []string{"10.0.0", "0.0.0.0", "::", "::ffff:0.0.0.0", "db.example.com", "fe80::1%eth0"} {
		_, err := DecodeJSON([]byte(base(bad)))
		var ps Problems
		if err == nil || !errors.As(err, &ps) {
			t.Errorf("%q: got %v", bad, err)
			continue
		}
		if len(ps) != 1 || ps[0].Path != "servers.pg.address" || ps[0].Message != want {
			t.Errorf("%q: got %+v", bad, ps)
		}
	}
}

func TestKedgrAddressGrammar(t *testing.T) {
	doc := func(kedgr string) string {
		return fmt.Sprintf(`{
 "project":"demo","network":"demo",
 "servers":{"pg":{"ssh":"ops@10.0.0.5","address":"10.0.0.5","kedgr_address":%q}},
 "apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}}}
}`, kedgr)
	}
	for _, ok := range []string{"100.64.0.5", "10.0.0.9", "fd00::9"} {
		if _, err := DecodeJSON([]byte(doc(ok))); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	want := `servers.pg.kedgr_address: use one private or VPN IP address of the server, such as 100.64.0.5`
	for _, bad := range []string{"10.0.0", "0.0.0.0", "127.0.0.1", "8.8.8.8", "vpn.example", "fe80::1%eth0"} {
		_, err := DecodeJSON([]byte(doc(bad)))
		var ps Problems
		if err == nil || !errors.As(err, &ps) {
			t.Errorf("%q: got %v", bad, err)
			continue
		}
		if len(ps) != 1 || ps[0].Path != "servers.pg.kedgr_address" || ps[0].Message != want {
			t.Errorf("%q: got %+v", bad, ps)
		}
	}
}

func TestKedgrAddressNeedsAddress(t *testing.T) {
	doc := `{
 "project":"demo","network":"demo",
 "servers":{"pg":{"ssh":"ops@10.0.0.5","kedgr_address":"100.64.0.5"}},
 "apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}}}
}`
	_, err := DecodeJSON([]byte(doc))
	want := `servers.pg.kedgr_address: set servers.pg.address too; Docker Swarm keeps using it`
	var ps Problems
	if err == nil || !errors.As(err, &ps) {
		t.Fatalf("got %v", err)
	}
	if len(ps) != 1 || ps[0].Path != "servers.pg.kedgr_address" || ps[0].Message != want {
		t.Fatalf("got %+v", ps)
	}
}

func TestKedgrAddressIsUniqueAcrossServers(t *testing.T) {
	doc := func(servers string) string {
		return fmt.Sprintf(`{
 "project":"demo","network":"demo",
 "servers":%s,
 "apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{"placement":{"server":"pg"}}}}}
}`, servers)
	}
	cases := []struct {
		name, servers, path, want string
	}{
		{
			name: "equals another address",
			servers: `{
  "api1":{"ssh":"ops@10.0.0.6","address":"10.0.0.6","agent":true},
  "pg":{"ssh":"ops@10.0.0.5","address":"10.0.0.5","kedgr_address":"10.0.0.6"}
 }`,
			path: "servers.pg.kedgr_address",
			want: "servers.pg.kedgr_address: 10.0.0.6 is also an address of server api1",
		},
		{
			name: "equals another kedgr_address",
			servers: `{
  "api1":{"ssh":"ops@10.0.0.6","address":"10.0.0.6","kedgr_address":"100.64.0.6","agent":true},
  "pg":{"ssh":"ops@10.0.0.5","address":"10.0.0.5","kedgr_address":"100.64.0.6"}
 }`,
			path: "servers.pg.kedgr_address",
			want: "servers.pg.kedgr_address: 100.64.0.6 is also an address of server api1",
		},
		{
			name: "equals another kedgr_address as mapped form",
			servers: `{
  "api1":{"ssh":"ops@10.0.0.6","address":"10.0.0.6","kedgr_address":"100.64.0.6","agent":true},
  "pg":{"ssh":"ops@10.0.0.5","address":"10.0.0.5","kedgr_address":"::ffff:100.64.0.6"}
 }`,
			path: "servers.pg.kedgr_address",
			want: "servers.pg.kedgr_address: 100.64.0.6 is also an address of server api1",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := DecodeJSON([]byte(doc(tc.servers)))
			var ps Problems
			if err == nil || !errors.As(err, &ps) {
				t.Fatalf("got %v", err)
			}
			found := false
			for _, p := range ps {
				if p.Path == tc.path && p.Message == tc.want {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("got %+v, want %s at %s", ps, tc.want, tc.path)
			}
		})
	}
	sameAsOwn := `{
  "pg":{"ssh":"ops@10.0.0.5","address":"10.0.0.5","kedgr_address":"10.0.0.5"}
 }`
	if _, err := DecodeJSON([]byte(doc(sameAsOwn))); err != nil {
		t.Fatalf("equal to own address: %v", err)
	}
}

func TestServerWithoutKedgrAddressMarshalsAsBefore(t *testing.T) {
	m, err := DecodeJSON([]byte(`{
 "project":"demo","network":"demo",
 "servers":{"pg":{"ssh":"ops@10.0.0.5","address":"10.0.0.5"}},
 "apps":{"api":{"kind":"image","image":"ghcr.io/acme/api","roles":{"web":{}}}}
}`))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "kedgr_address") {
		t.Fatalf("a server without kedgr_address marshals with the key: %s", b)
	}
}

func TestKedgrAPIAddress(t *testing.T) {
	with := Server{Address: "10.0.0.5", KedgrAddress: "100.64.0.5"}
	if got := with.KedgrAPIAddress(); got != "100.64.0.5" {
		t.Errorf("set: got %q", got)
	}
	unset := Server{Address: "10.0.0.5"}
	if got := unset.KedgrAPIAddress(); got != "10.0.0.5" {
		t.Errorf("unset: got %q", got)
	}
}
