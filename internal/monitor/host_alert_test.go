package monitor

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestHostAlertNamesServerOnBothChannels(t *testing.T) {
	for _, tc := range []struct {
		name, env, server, check, detail, text string
		hosted                                 []string
	}{
		{"environment", "lab", "", "probe:site", "HTTP 503", "🟠 demo/lab probe:site: HTTP 503", nil},
		{"server", "", "hills", "public_ports", "published port", "🟠 server hills public_ports: published port", nil},
		{"server with hosted", "", "hills", "public_ports", "published port", "🟠 server hills (blog/prod, shop/prod) public_ports: published port", []string{"blog/prod", "shop/prod"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, openStore(t))
			r.m.Env = tc.env
			r.m.Server = tc.server
			r.m.Hosted = tc.hosted
			if tc.server != "" {
				r.m.Project = ""
			}
			ch := &scripted{name: tc.check, interval: time.Minute, failures: 1}
			ch.set(Warning, tc.detail)
			r.checks = []Check{ch}
			tg := &recordTransport{reply: `{"ok":true}`}
			hook := &recordTransport{}
			r.m.Notifier = func(context.Context) (Notifier, time.Duration, error) {
				return Notifiers{
					&Telegram{Token: testToken, ChatID: "1", HTTP: &http.Client{Transport: tg}},
					&Webhook{URL: "https://example.test/alerts", Client: &http.Client{Transport: hook}},
				}, 0, nil
			}
			r.step(0)
			if row := r.stored(tc.check); row.NotifiedState != Warning {
				t.Fatalf("notification not recorded: %+v", row)
			}
			readBody := func(req *http.Request) []byte {
				t.Helper()
				if req == nil {
					t.Fatal("channel received no request")
				}
				copy, err := req.GetBody()
				if err != nil {
					t.Fatal(err)
				}
				defer copy.Close()
				body, err := io.ReadAll(copy)
				if err != nil {
					t.Fatal(err)
				}
				return body
			}
			form, err := url.ParseQuery(string(readBody(tg.last)))
			if err != nil || form.Get("text") != tc.text {
				t.Errorf("Telegram text = %q, want %q (%v)", form.Get("text"), tc.text, err)
			}
			want := map[string]string{
				"environment": tc.env, "kind": "check", "name": tc.check, "state": "warning", "detail": tc.detail,
				"since": r.now.Format(time.RFC3339), "text": tc.text,
			}
			if tc.server != "" {
				want["server"] = tc.server
			} else {
				want["project"] = "demo"
			}
			var got map[string]string
			if err := json.Unmarshal(readBody(hook.last), &got); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("webhook = %v, want %v (%v)", got, want, err)
			}
			if tc.server != "" {
				if _, ok := got["hosted"]; ok {
					t.Errorf("webhook has unexpected hosted key: %v", got)
				}
			}
		})
	}
}

func TestHostAlertOmitsHostedForAnotherServer(t *testing.T) {
	r := newRig(t, openStore(t))
	r.m.Project = ""
	r.m.Env = ""
	r.m.Server = "hills"
	r.m.Hosted = []string{"blog/prod"}
	r.m.ServerFor = func(name string) string {
		if name == "server:other" {
			return "other"
		}
		return ""
	}
	ch := &scripted{name: "server:other", interval: time.Minute, failures: 1}
	ch.set(Warning, "node down")
	r.checks = []Check{ch}
	r.step(0)
	got := r.notifier.messages()
	if len(got) != 1 {
		t.Fatalf("messages = %v", got)
	}
	want := "🟠 server other server:other: node down"
	if got[0] != want {
		t.Errorf("text = %q, want %q", got[0], want)
	}
	if strings.Contains(got[0], "(") {
		t.Errorf("remote server alert names hosted environments: %q", got[0])
	}
}

func TestHostAlertReminderNamesHostedEnvironments(t *testing.T) {
	r := newRig(t, openStore(t))
	r.m.Project = ""
	r.m.Env = ""
	r.m.Server = "hills"
	r.m.Hosted = []string{"blog/prod", "shop/prod"}
	c := &scripted{name: "public_ports", interval: 30 * time.Second, failures: 1}
	r.checks = []Check{c}
	r.reminder = time.Hour
	c.set(Warning, "published port")
	r.step(0)
	expectMessages(t, r.notifier.messages(), "🟠 server hills (blog/prod, shop/prod) public_ports: published port")
	for i := 0; i < 119; i++ {
		r.step(30 * time.Second)
	}
	expectMessages(t, r.notifier.messages(), "🟠 server hills (blog/prod, shop/prod) public_ports: published port")
	r.step(30 * time.Second)
	expectMessages(t, r.notifier.messages(),
		"🟠 server hills (blog/prod, shop/prod) public_ports: published port",
		"🔁 still failing: server hills (blog/prod, shop/prod) public_ports: published port")
}

func TestHostFindingAlertNamesServerOnBothChannels(t *testing.T) {
	for _, tc := range []struct {
		name, state, text, detail string
		hosted, added             []string
	}{
		{"one finding", Warning, "🟠 new finding: server hills (blog/prod, shop/prod) public_ports: 5432 PostgreSQL on 0.0.0.0",
			"5432 PostgreSQL on 0.0.0.0", []string{"blog/prod", "shop/prod"}, []string{"5432 PostgreSQL on 0.0.0.0"}},
		{"two critical findings", Critical, "🔴 new findings: server hills public_ports: 6379 Redis on ::, 7000 on 0.0.0.0",
			"6379 Redis on ::, 7000 on 0.0.0.0", nil, []string{"6379 Redis on ::", "7000 on 0.0.0.0"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, openStore(t))
			r.m.Project, r.m.Env, r.m.Server, r.m.Hosted = "", "", "hills", tc.hosted
			ch := &scripted{name: "public_ports", interval: time.Minute, failures: 1}
			first := Finding{Key: "0.0.0.0:22000", Text: "22000 on 0.0.0.0"}
			ch.setResult(Result{State: tc.state, Detail: "listening on a public address: 22000 on 0.0.0.0.", Findings: []Finding{first}})
			r.checks = []Check{ch}
			tg := &recordTransport{reply: `{"ok":true}`}
			hook := &recordTransport{}
			r.m.Notifier = func(context.Context) (Notifier, time.Duration, error) {
				return Notifiers{
					&Telegram{Token: testToken, ChatID: "1", HTTP: &http.Client{Transport: tg}},
					&Webhook{URL: "https://example.test/alerts", Client: &http.Client{Transport: hook}},
				}, 0, nil
			}
			r.step(0)
			since := r.now
			findings := []Finding{first}
			for i, text := range tc.added {
				findings = append(findings, Finding{Key: fmt.Sprintf("added-%d", i), Text: text})
			}
			ch.setResult(Result{State: tc.state, Detail: "listening on a public address: all of them.", Findings: findings})
			r.step(time.Minute)
			if tg.calls != 2 || hook.calls != 2 {
				t.Fatalf("sends: Telegram %d, webhook %d, want 2 each", tg.calls, hook.calls)
			}
			form, err := url.ParseQuery(string(requestBody(t, tg.last)))
			if err != nil || form.Get("text") != tc.text {
				t.Errorf("Telegram text = %q, want %q (%v)", form.Get("text"), tc.text, err)
			}
			want := map[string]string{
				"environment": "", "kind": "check", "name": "public_ports", "state": tc.state, "detail": tc.detail,
				"since": since.Format(time.RFC3339), "text": tc.text, "server": "hills",
			}
			var got map[string]string
			if err := json.Unmarshal(requestBody(t, hook.last), &got); err != nil || !reflect.DeepEqual(got, want) {
				t.Errorf("webhook = %v, want %v (%v)", got, want, err)
			}
			if row := r.stored("public_ports"); row.Detail != "listening on a public address: all of them." || !row.Notified.Equal(since) {
				t.Errorf("stored check after the finding alert: %+v", row)
			}
		})
	}
}

// requestBody reads a copy of the body of a request that a recordTransport kept.
func requestBody(t *testing.T, req *http.Request) []byte {
	t.Helper()
	if req == nil {
		t.Fatal("channel received no request")
	}
	body, err := req.GetBody()
	if err != nil {
		t.Fatal(err)
	}
	defer body.Close()
	data, err := io.ReadAll(body)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
