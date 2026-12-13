package setup

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"kedgr/internal/agent"
	"kedgr/internal/agentclient"
	"kedgr/internal/credstore"
	"kedgr/internal/credstore/credtest"
)

type faultyStore struct {
	*credtest.Memory
	getErr   func(credstore.Key) error
	onSet    func(credstore.Key)
	onDelete func(credstore.Key)

	mu    sync.Mutex
	calls int
	gets  int
	sets  int
	dels  int
}

func newFaultyStore() *faultyStore {
	return &faultyStore{Memory: credtest.NewMemory()}
}

func (f *faultyStore) Get(k credstore.Key) (string, error) {
	f.mu.Lock()
	f.calls++
	f.gets++
	getErr := f.getErr
	f.mu.Unlock()
	if getErr != nil {
		if err := getErr(k); err != nil {
			return "", err
		}
	}
	return f.Memory.Get(k)
}

func (f *faultyStore) Set(k credstore.Key, secret string) error {
	f.mu.Lock()
	f.calls++
	f.sets++
	onSet := f.onSet
	f.mu.Unlock()
	if onSet != nil {
		onSet(k)
	}
	return f.Memory.Set(k, secret)
}

func (f *faultyStore) Delete(k credstore.Key) (bool, error) {
	f.mu.Lock()
	f.calls++
	f.dels++
	onDelete := f.onDelete
	f.mu.Unlock()
	if onDelete != nil {
		onDelete(k)
	}
	return f.Memory.Delete(k)
}

func (f *faultyStore) Calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func (f *faultyStore) Sets() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sets
}

func (f *faultyStore) Deletes() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dels
}

const (
	carryProject        = "shop"
	carryEnv            = "p5"
	carryVar            = "CUSTOM_TOKEN"
	carryOldURL         = "http://10.0.0.5:7710"
	carryNewIP          = "100.64.0.5"
	carryNewURL         = "http://100.64.0.5:7710"
	carryOldToken       = "bty.shop.p5.oldtokenvalue"
	carryNewToken       = "bty.shop.p5.newtokenvalue"
	carryEnvToken       = "bty.shop.p5.envtokenvalue"
	carryNoteN1         = "; the test store could not be read, so a token saved there for the agent's old address was not moved"
	carryNoteN2         = "; the token saved in the test store for the agent's old address could not be moved and stays there"
	carryNoteN3         = "; the test store holds a different token for each of the agent's addresses and both were kept"
	carryNoteN4         = "; the token stored for the old address could not be removed"
	carryNoteOtherAgent = "; a token saved on this machine for the old address is not this agent's, so it was left there"
	carryNoteNewToken   = "; a new token was made, so the token saved on this machine for the old address was left there"
	carryErrE1          = "the admin token could not be moved to the agent's new address in the test store, which holds its only copy on this machine: restore access to the test store, or set the token in $CUSTOM_TOKEN, then run setup again"
	carryErrE2          = "the test store holds two different admin tokens for shop/p5, one for the agent's old address and one for its new address: set the one that works in $CUSTOM_TOKEN, then run setup again"
)

func carryAgentFile(tokens ...agent.Token) *agent.File {
	return &agent.File{
		Environments: []agent.Hosted{{
			Project:     carryProject,
			Environment: carryEnv,
			Tokens:      tokens,
		}},
	}
}

func carryEnvEntry(url string) agentclient.Environment {
	return agentclient.Environment{URL: url, TokenEnv: carryVar}
}

func carryKey(url string) credstore.Key {
	return agentclient.StoreKey(carryProject, carryEnv, carryEnvEntry(url))
}

func writeCarryFixture(t *testing.T, url string) (string, []byte) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cli.json")
	raw := []byte(`{"projects":{"shop":{"environments":{"p5":{"url":"` + url + `","token_env":"` + carryVar + `"}}}}}` + "\n")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, raw
}

func newCarrySession(path string, listenIP string, store credstore.Store, envVal string, dry bool) *Session {
	return &Session{
		DryRun: dry,
		existing: carryAgentFile(agent.Token{
			Name:   "admin",
			Scope:  "admin",
			Digest: agent.Digest(carryOldToken),
		}),
		Opts: Options{
			Project:    carryProject,
			Env:        carryEnv,
			ListenIP:   net.ParseIP(listenIP),
			ListenPort: 7710,
			CLIConfig:  path,
			Tokens:     store,
			Getenv: func(name string) string {
				if name == carryVar {
					return envVal
				}
				return ""
			},
		},
	}
}

func readCarryURL(t *testing.T, path string) string {
	t.Helper()
	c, err := agentclient.ReadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	return c.Projects[carryProject].Environments[carryEnv].URL
}

func TestCLIConfigCarriesAStoredTokenToTheNewURL(t *testing.T) {
	path, _ := writeCarryFixture(t, carryOldURL)
	store := newFaultyStore()
	if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
		t.Fatal(err)
	}
	var urlAtSet, urlAtDelete string
	store.onSet = func(credstore.Key) { urlAtSet = readCarryURL(t, path) }
	store.onDelete = func(credstore.Key) { urlAtDelete = readCarryURL(t, path) }

	s := newCarrySession(path, carryNewIP, store, "", false)
	status, detail, err := cliConfigStep(context.Background(), s)
	if err != nil {
		t.Fatalf("cliConfigStep failed: %v", err)
	}
	if status != StatusChanged {
		t.Fatalf("status = %q, want %q", status, StatusChanged)
	}
	if strings.Contains(detail, carryOldToken) {
		t.Fatalf("detail leaked token: %q", detail)
	}
	if strings.Contains(detail, "; ") {
		t.Fatalf("unexpected note in detail: %q", detail)
	}
	if got := readCarryURL(t, path); got != carryNewURL {
		t.Fatalf("config url = %q, want %q", got, carryNewURL)
	}
	if urlAtSet != carryOldURL {
		t.Fatalf("config url at Set = %q, want %q (Set must precede write)", urlAtSet, carryOldURL)
	}
	if urlAtDelete != carryNewURL {
		t.Fatalf("config url at Delete = %q, want %q (write must precede Delete)", urlAtDelete, carryNewURL)
	}
	if got, err := store.Memory.Get(carryKey(carryNewURL)); err != nil || got != carryOldToken {
		t.Fatalf("new key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
	}
	if _, err := store.Memory.Get(carryKey(carryOldURL)); !errors.Is(err, credstore.ErrNotFound) {
		t.Fatalf("old key err = %v, want ErrNotFound", err)
	}
	tok, src, err := s.existingCredential()
	if err != nil || tok != carryOldToken || src != agentclient.TokenFromStore {
		t.Fatalf("existingCredential = (%q, %q, %v), want (%q, %q, nil)", tok, src, err, carryOldToken, agentclient.TokenFromStore)
	}
	nodeTok, err := s.nodeAdminToken()
	if err != nil || nodeTok != carryOldToken {
		t.Fatalf("nodeAdminToken = (%q, %v), want (%q, nil)", nodeTok, err, carryOldToken)
	}
}

func TestCLIConfigWithOnlyATrailingSlashChangeCallsNoStore(t *testing.T) {
	path, _ := writeCarryFixture(t, carryOldURL+"/")
	store := newFaultyStore()
	if err := store.Memory.Set(carryKey(carryOldURL+"/"), carryOldToken); err != nil {
		t.Fatal(err)
	}

	s := newCarrySession(path, "10.0.0.5", store, "", false)
	status, detail, err := cliConfigStep(context.Background(), s)
	if err != nil {
		t.Fatalf("cliConfigStep failed: %v", err)
	}
	if status != StatusChanged {
		t.Fatalf("status = %q, want %q", status, StatusChanged)
	}
	if strings.Contains(detail, "; ") {
		t.Fatalf("unexpected note in detail: %q", detail)
	}
	if got := readCarryURL(t, path); got != carryOldURL {
		t.Fatalf("config url = %q, want %q", got, carryOldURL)
	}
	if store.Calls() != 0 {
		t.Fatalf("store calls = %d, want 0", store.Calls())
	}
	tok, src, err := s.existingCredential()
	if err != nil || tok != carryOldToken || src != agentclient.TokenFromStore {
		t.Fatalf("existingCredential = (%q, %q, %v), want (%q, %q, nil)", tok, src, err, carryOldToken, agentclient.TokenFromStore)
	}
}

func TestCLIConfigKeepsOneCopyOfTheSameToken(t *testing.T) {
	path, _ := writeCarryFixture(t, carryOldURL)
	store := newFaultyStore()
	if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
		t.Fatal(err)
	}
	if err := store.Memory.Set(carryKey(carryNewURL), carryOldToken); err != nil {
		t.Fatal(err)
	}
	var urlAtDelete string
	store.onDelete = func(credstore.Key) { urlAtDelete = readCarryURL(t, path) }

	s := newCarrySession(path, carryNewIP, store, "", false)
	status, detail, err := cliConfigStep(context.Background(), s)
	if err != nil {
		t.Fatalf("cliConfigStep failed: %v", err)
	}
	if status != StatusChanged {
		t.Fatalf("status = %q, want %q", status, StatusChanged)
	}
	if strings.Contains(detail, "; ") {
		t.Fatalf("unexpected note in detail: %q", detail)
	}
	if store.Sets() != 0 {
		t.Fatalf("store sets = %d, want 0", store.Sets())
	}
	if urlAtDelete != carryNewURL {
		t.Fatalf("config url at Delete = %q, want %q", urlAtDelete, carryNewURL)
	}
	if got := readCarryURL(t, path); got != carryNewURL {
		t.Fatalf("config url = %q, want %q", got, carryNewURL)
	}
	if got, err := store.Memory.Get(carryKey(carryNewURL)); err != nil || got != carryOldToken {
		t.Fatalf("new key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
	}
	if _, err := store.Memory.Get(carryKey(carryOldURL)); !errors.Is(err, credstore.ErrNotFound) {
		t.Fatalf("old key err = %v, want ErrNotFound", err)
	}
}

func TestCLIConfigRefusesTwoDifferentStoredTokens(t *testing.T) {
	path, before := writeCarryFixture(t, carryOldURL)
	store := newFaultyStore()
	if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
		t.Fatal(err)
	}
	if err := store.Memory.Set(carryKey(carryNewURL), carryNewToken); err != nil {
		t.Fatal(err)
	}

	s := newCarrySession(path, carryNewIP, store, "", false)
	_, _, err := cliConfigStep(context.Background(), s)
	if err == nil || err.Error() != carryErrE2 {
		t.Fatalf("err = %v, want %q", err, carryErrE2)
	}
	if strings.Contains(err.Error(), carryOldToken) || strings.Contains(err.Error(), carryNewToken) {
		t.Fatalf("error leaked token: %v", err)
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(after) != string(before) {
		t.Fatalf("config bytes changed:\ngot:  %s\nwant: %s", after, before)
	}
	if got, err := store.Memory.Get(carryKey(carryOldURL)); err != nil || got != carryOldToken {
		t.Fatalf("old key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
	}
	if got, err := store.Memory.Get(carryKey(carryNewURL)); err != nil || got != carryNewToken {
		t.Fatalf("new key = (%q, %v), want (%q, nil)", got, err, carryNewToken)
	}
	if store.Sets() != 0 || store.Deletes() != 0 {
		t.Fatalf("sets=%d deletes=%d, want 0/0", store.Sets(), store.Deletes())
	}
}

func TestCLIConfigKeepsBothStoredTokensWhenTheVariableIsSet(t *testing.T) {
	path, _ := writeCarryFixture(t, carryOldURL)
	store := newFaultyStore()
	if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
		t.Fatal(err)
	}
	if err := store.Memory.Set(carryKey(carryNewURL), carryNewToken); err != nil {
		t.Fatal(err)
	}

	s := newCarrySession(path, carryNewIP, store, carryEnvToken, false)
	status, detail, err := cliConfigStep(context.Background(), s)
	if err != nil {
		t.Fatalf("cliConfigStep failed: %v", err)
	}
	if status != StatusChanged {
		t.Fatalf("status = %q, want %q", status, StatusChanged)
	}
	if !strings.HasSuffix(detail, carryNoteN3) {
		t.Fatalf("detail = %q, want suffix %q", detail, carryNoteN3)
	}
	if strings.Contains(detail, carryOldToken) || strings.Contains(detail, carryNewToken) || strings.Contains(detail, carryEnvToken) {
		t.Fatalf("detail leaked token: %q", detail)
	}
	if got := readCarryURL(t, path); got != carryNewURL {
		t.Fatalf("config url = %q, want %q", got, carryNewURL)
	}
	if got, err := store.Memory.Get(carryKey(carryOldURL)); err != nil || got != carryOldToken {
		t.Fatalf("old key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
	}
	if got, err := store.Memory.Get(carryKey(carryNewURL)); err != nil || got != carryNewToken {
		t.Fatalf("new key = (%q, %v), want (%q, nil)", got, err, carryNewToken)
	}
	if store.Sets() != 0 || store.Deletes() != 0 {
		t.Fatalf("sets=%d deletes=%d, want 0/0", store.Sets(), store.Deletes())
	}
}

func TestCLIConfigWithAnUnreadableStoreAndTheVariableSet(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"unavailable", credstore.ErrUnavailable},
		{"given up", credstore.ErrGivenUp},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, _ := writeCarryFixture(t, carryOldURL)
			store := newFaultyStore()
			store.getErr = func(credstore.Key) error { return tc.err }

			s := newCarrySession(path, carryNewIP, store, carryEnvToken, false)
			status, detail, err := cliConfigStep(context.Background(), s)
			if err != nil {
				t.Fatalf("cliConfigStep failed: %v", err)
			}
			if status != StatusChanged {
				t.Fatalf("status = %q, want %q", status, StatusChanged)
			}
			if !strings.HasSuffix(detail, carryNoteN1) {
				t.Fatalf("detail = %q, want suffix %q", detail, carryNoteN1)
			}
			if got := readCarryURL(t, path); got != carryNewURL {
				t.Fatalf("config url = %q, want %q", got, carryNewURL)
			}
			if store.Calls() != 1 {
				t.Fatalf("store calls = %d, want 1", store.Calls())
			}

			tokStatus, tokDetail, tokErr := tokenStoreStep(context.Background(), s)
			if tokErr != nil || tokStatus != StatusOK || tokDetail != "the admin token is in $"+carryVar {
				t.Fatalf("tokenStoreStep = (%q, %q, %v), want (%q, %q, nil)", tokStatus, tokDetail, tokErr, StatusOK, "the admin token is in $"+carryVar)
			}
		})
	}
}

func TestCLIConfigWithAnUnreadableStoreAndNoVariable(t *testing.T) {
	cases := []struct {
		name string
		err  error
	}{
		{"unavailable", credstore.ErrUnavailable},
		{"given up", credstore.ErrGivenUp},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path, _ := writeCarryFixture(t, carryOldURL)
			store := newFaultyStore()
			store.getErr = func(credstore.Key) error { return tc.err }

			s := newCarrySession(path, carryNewIP, store, "", false)
			status, detail, err := cliConfigStep(context.Background(), s)
			if err != nil {
				t.Fatalf("cliConfigStep failed: %v", err)
			}
			if status != StatusChanged {
				t.Fatalf("status = %q, want %q", status, StatusChanged)
			}
			if !strings.HasSuffix(detail, carryNoteN1) {
				t.Fatalf("detail = %q, want suffix %q", detail, carryNoteN1)
			}
			if got := readCarryURL(t, path); got != carryNewURL {
				t.Fatalf("config url = %q, want %q", got, carryNewURL)
			}
			if store.Calls() != 1 {
				t.Fatalf("store calls = %d, want 1", store.Calls())
			}

			tokStatus, tokDetail, tokErr := tokenStoreStep(context.Background(), s)
			wantTokDetail := "no admin token on this machine: set $" + carryVar + ", or run setup with --new-token"
			if tokErr != nil || tokStatus != StatusSkipped || tokDetail != wantTokDetail {
				t.Fatalf("tokenStoreStep = (%q, %q, %v), want (%q, %q, nil)", tokStatus, tokDetail, tokErr, StatusSkipped, wantTokDetail)
			}
		})
	}
}

func TestCLIConfigSetFailureWithTheVariableSet(t *testing.T) {
	path, _ := writeCarryFixture(t, carryOldURL)
	store := newFaultyStore()
	if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
		t.Fatal(err)
	}
	store.SetErr = credstore.ErrUnavailable

	s := newCarrySession(path, carryNewIP, store, carryEnvToken, false)
	status, detail, err := cliConfigStep(context.Background(), s)
	if err != nil {
		t.Fatalf("cliConfigStep failed: %v", err)
	}
	if status != StatusChanged {
		t.Fatalf("status = %q, want %q", status, StatusChanged)
	}
	if !strings.HasSuffix(detail, carryNoteN2) {
		t.Fatalf("detail = %q, want suffix %q", detail, carryNoteN2)
	}
	if strings.Contains(detail, carryOldToken) || strings.Contains(detail, carryEnvToken) {
		t.Fatalf("detail leaked token: %q", detail)
	}
	if got := readCarryURL(t, path); got != carryNewURL {
		t.Fatalf("config url = %q, want %q", got, carryNewURL)
	}
	if got, err := store.Memory.Get(carryKey(carryOldURL)); err != nil || got != carryOldToken {
		t.Fatalf("old key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
	}
	if _, err := store.Memory.Get(carryKey(carryNewURL)); !errors.Is(err, credstore.ErrNotFound) {
		t.Fatalf("new key err = %v, want ErrNotFound", err)
	}
	if store.Deletes() != 0 {
		t.Fatalf("store deletes = %d, want 0", store.Deletes())
	}
}

func TestCLIConfigSetFailureWithoutTheVariableWritesNothing(t *testing.T) {
	path, before := writeCarryFixture(t, carryOldURL)
	store := newFaultyStore()
	if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
		t.Fatal(err)
	}
	store.SetErr = credstore.ErrUnavailable

	s := newCarrySession(path, carryNewIP, store, "", false)
	_, _, err := cliConfigStep(context.Background(), s)
	if err == nil || err.Error() != carryErrE1 {
		t.Fatalf("err = %v, want %q", err, carryErrE1)
	}
	if strings.Contains(err.Error(), carryOldToken) {
		t.Fatalf("error leaked token: %v", err)
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(after) != string(before) {
		t.Fatalf("config bytes changed:\ngot:  %s\nwant: %s", after, before)
	}
	if got, err := store.Memory.Get(carryKey(carryOldURL)); err != nil || got != carryOldToken {
		t.Fatalf("old key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
	}
	if _, err := store.Memory.Get(carryKey(carryNewURL)); !errors.Is(err, credstore.ErrNotFound) {
		t.Fatalf("new key err = %v, want ErrNotFound", err)
	}
	if store.Deletes() != 0 {
		t.Fatalf("store deletes = %d, want 0", store.Deletes())
	}
}

func TestCLIConfigUnreadableNewKey(t *testing.T) {
	newAccount := carryKey(carryNewURL).Account()

	t.Run("with variable", func(t *testing.T) {
		path, _ := writeCarryFixture(t, carryOldURL)
		store := newFaultyStore()
		if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
			t.Fatal(err)
		}
		store.getErr = func(k credstore.Key) error {
			if k.Account() == newAccount {
				return credstore.ErrUnavailable
			}
			return nil
		}

		s := newCarrySession(path, carryNewIP, store, carryEnvToken, false)
		status, detail, err := cliConfigStep(context.Background(), s)
		if err != nil {
			t.Fatalf("cliConfigStep failed: %v", err)
		}
		if status != StatusChanged {
			t.Fatalf("status = %q, want %q", status, StatusChanged)
		}
		if !strings.HasSuffix(detail, carryNoteN2) {
			t.Fatalf("detail = %q, want suffix %q", detail, carryNoteN2)
		}
		if store.Sets() != 0 || store.Deletes() != 0 {
			t.Fatalf("sets=%d deletes=%d, want 0/0", store.Sets(), store.Deletes())
		}
		if got := readCarryURL(t, path); got != carryNewURL {
			t.Fatalf("config url = %q, want %q", got, carryNewURL)
		}
		if got, err := store.Memory.Get(carryKey(carryOldURL)); err != nil || got != carryOldToken {
			t.Fatalf("old key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
		}
	})

	t.Run("without variable", func(t *testing.T) {
		path, before := writeCarryFixture(t, carryOldURL)
		store := newFaultyStore()
		if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
			t.Fatal(err)
		}
		store.getErr = func(k credstore.Key) error {
			if k.Account() == newAccount {
				return credstore.ErrUnavailable
			}
			return nil
		}

		s := newCarrySession(path, carryNewIP, store, "", false)
		_, _, err := cliConfigStep(context.Background(), s)
		if err == nil || err.Error() != carryErrE1 {
			t.Fatalf("err = %v, want %q", err, carryErrE1)
		}
		after, readErr := os.ReadFile(path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if string(after) != string(before) {
			t.Fatalf("config bytes changed:\ngot:  %s\nwant: %s", after, before)
		}
		if store.Sets() != 0 || store.Deletes() != 0 {
			t.Fatalf("sets=%d deletes=%d, want 0/0", store.Sets(), store.Deletes())
		}
		if got, err := store.Memory.Get(carryKey(carryOldURL)); err != nil || got != carryOldToken {
			t.Fatalf("old key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
		}
	})
}

func TestCLIConfigDryRunCallsNoStore(t *testing.T) {
	path, before := writeCarryFixture(t, carryOldURL)
	store := newFaultyStore()
	if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
		t.Fatal(err)
	}

	s := newCarrySession(path, carryNewIP, store, "", true)
	status, detail, err := cliConfigStep(context.Background(), s)
	if err != nil {
		t.Fatalf("cliConfigStep failed: %v", err)
	}
	if status != StatusWouldChange {
		t.Fatalf("status = %q, want %q", status, StatusWouldChange)
	}
	if detail != "would write p5 to cli.json" {
		t.Fatalf("detail = %q, want %q", detail, "would write p5 to cli.json")
	}
	if store.Calls() != 0 {
		t.Fatalf("store calls = %d, want 0", store.Calls())
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(after) != string(before) {
		t.Fatalf("config bytes changed in dry run")
	}
	if got, err := store.Memory.Get(carryKey(carryOldURL)); err != nil || got != carryOldToken {
		t.Fatalf("old key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
	}
	if _, err := store.Memory.Get(carryKey(carryNewURL)); !errors.Is(err, credstore.ErrNotFound) {
		t.Fatalf("new key err = %v, want ErrNotFound", err)
	}
}

func TestCLIConfigWithAnUnchangedURLCallsNoStore(t *testing.T) {
	path, before := writeCarryFixture(t, carryOldURL)
	store := newFaultyStore()
	if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
		t.Fatal(err)
	}

	s := newCarrySession(path, "10.0.0.5", store, "", false)
	status, _, err := cliConfigStep(context.Background(), s)
	if err != nil {
		t.Fatalf("cliConfigStep failed: %v", err)
	}
	if status != StatusOK {
		t.Fatalf("status = %q, want %q", status, StatusOK)
	}
	if store.Calls() != 0 {
		t.Fatalf("store calls = %d, want 0", store.Calls())
	}
	after, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(after) != string(before) {
		t.Fatalf("config bytes changed")
	}
}

func TestCLIConfigReportsAnOldCredentialItCouldNotRemove(t *testing.T) {
	path, _ := writeCarryFixture(t, carryOldURL)
	store := newFaultyStore()
	if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
		t.Fatal(err)
	}
	store.DeleteErr = credstore.ErrUnavailable

	s := newCarrySession(path, carryNewIP, store, "", false)
	status, detail, err := cliConfigStep(context.Background(), s)
	if err != nil {
		t.Fatalf("cliConfigStep failed: %v", err)
	}
	if status != StatusChanged {
		t.Fatalf("status = %q, want %q", status, StatusChanged)
	}
	if !strings.HasSuffix(detail, carryNoteN4) {
		t.Fatalf("detail = %q, want suffix %q", detail, carryNoteN4)
	}
	if strings.Contains(detail, carryOldToken) {
		t.Fatalf("detail leaked token: %q", detail)
	}
	if got := readCarryURL(t, path); got != carryNewURL {
		t.Fatalf("config url = %q, want %q", got, carryNewURL)
	}
	if got, err := store.Memory.Get(carryKey(carryNewURL)); err != nil || got != carryOldToken {
		t.Fatalf("new key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
	}
	tok, src, err := s.existingCredential()
	if err != nil || tok != carryOldToken || src != agentclient.TokenFromStore {
		t.Fatalf("existingCredential = (%q, %q, %v), want (%q, %q, nil)", tok, src, err, carryOldToken, agentclient.TokenFromStore)
	}
}

func TestCLIConfigWithNoStoredTokenWritesQuietly(t *testing.T) {
	path, _ := writeCarryFixture(t, carryOldURL)
	store := newFaultyStore()

	s := newCarrySession(path, carryNewIP, store, "", false)
	status, detail, err := cliConfigStep(context.Background(), s)
	if err != nil {
		t.Fatalf("cliConfigStep failed: %v", err)
	}
	if status != StatusChanged {
		t.Fatalf("status = %q, want %q", status, StatusChanged)
	}
	if strings.Contains(detail, "; ") {
		t.Fatalf("unexpected note in detail: %q", detail)
	}
	if got := readCarryURL(t, path); got != carryNewURL {
		t.Fatalf("config url = %q, want %q", got, carryNewURL)
	}
	if store.Calls() != 1 {
		t.Fatalf("store calls = %d, want 1", store.Calls())
	}
}

func TestCLIConfigSkipsStoreWhenDisabledOrEntryIsNew(t *testing.T) {
	t.Run("disabled store", func(t *testing.T) {
		path, _ := writeCarryFixture(t, carryOldURL)
		s := newCarrySession(path, carryNewIP, credstore.Bounded(context.Background(), credstore.None(), time.Hour), "", false)
		status, detail, err := cliConfigStep(context.Background(), s)
		if err != nil || status != StatusChanged || strings.Contains(detail, "; ") {
			t.Fatalf("cliConfigStep = (%q, %q, %v), want changed without note", status, detail, err)
		}
		if got := readCarryURL(t, path); got != carryNewURL {
			t.Fatalf("config url = %q, want %q", got, carryNewURL)
		}
	})

	t.Run("new entry", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "cli.json")
		store := newFaultyStore()
		store.getErr = func(credstore.Key) error { return credstore.ErrUnavailable }
		s := newCarrySession(path, carryNewIP, store, "", false)
		status, detail, err := cliConfigStep(context.Background(), s)
		if err != nil || status != StatusChanged || strings.Contains(detail, "; ") {
			t.Fatalf("cliConfigStep = (%q, %q, %v), want changed without note", status, detail, err)
		}
		if store.Calls() != 0 {
			t.Fatalf("store calls = %d, want 0", store.Calls())
		}
	})
}

// caseInsensitiveStore wraps credtest.Memory so keys match by strings.EqualFold of their account,
// like Windows Credential Manager.
type caseInsensitiveStore struct {
	mem  *credtest.Memory
	mu   sync.Mutex
	keys []credstore.Key
	dels int
}

func newCaseInsensitiveStore() *caseInsensitiveStore {
	return &caseInsensitiveStore{mem: credtest.NewMemory()}
}

func (c *caseInsensitiveStore) Name() string { return c.mem.Name() }

func (c *caseInsensitiveStore) matchLocked(k credstore.Key) (credstore.Key, bool) {
	acct := k.Account()
	for _, existing := range c.keys {
		if strings.EqualFold(existing.Account(), acct) {
			return existing, true
		}
	}
	return k, false
}

func (c *caseInsensitiveStore) seed(k credstore.Key, secret string) error {
	c.mu.Lock()
	target, ok := c.matchLocked(k)
	if !ok {
		c.keys = append(c.keys, k)
	}
	c.mu.Unlock()
	return c.mem.Set(target, secret)
}

func (c *caseInsensitiveStore) Get(k credstore.Key) (string, error) {
	c.mu.Lock()
	target, _ := c.matchLocked(k)
	c.mu.Unlock()
	return c.mem.Get(target)
}

func (c *caseInsensitiveStore) Set(k credstore.Key, secret string) error {
	c.mu.Lock()
	target, ok := c.matchLocked(k)
	if !ok {
		c.keys = append(c.keys, k)
	}
	c.mu.Unlock()
	return c.mem.Set(target, secret)
}

func (c *caseInsensitiveStore) Delete(k credstore.Key) (bool, error) {
	c.mu.Lock()
	c.dels++
	target, _ := c.matchLocked(k)
	c.mu.Unlock()
	return c.mem.Delete(target)
}

func (c *caseInsensitiveStore) Deletes() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dels
}

func TestCLIConfigCaseOnlyURLChangeKeepsTheStoredToken(t *testing.T) {
	const upperURL = "HTTP://10.0.0.5:7710"

	t.Run("case-insensitive store", func(t *testing.T) {
		path, _ := writeCarryFixture(t, upperURL)
		store := newCaseInsensitiveStore()
		if err := store.seed(carryKey(upperURL), carryOldToken); err != nil {
			t.Fatal(err)
		}

		s := newCarrySession(path, "10.0.0.5", store, "", false)
		status, detail, err := cliConfigStep(context.Background(), s)
		if err != nil {
			t.Fatalf("cliConfigStep failed: %v", err)
		}
		if status != StatusChanged {
			t.Fatalf("status = %q, want %q", status, StatusChanged)
		}
		if strings.Contains(detail, "; ") {
			t.Fatalf("unexpected note in detail: %q", detail)
		}
		if got := readCarryURL(t, path); got != carryOldURL {
			t.Fatalf("config url = %q, want %q", got, carryOldURL)
		}
		if got, err := store.Get(carryKey(carryOldURL)); err != nil || got != carryOldToken {
			t.Fatalf("new key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
		}
		if store.Deletes() != 0 {
			t.Fatalf("store deletes = %d, want 0", store.Deletes())
		}
		tok, src, err := s.existingCredential()
		if err != nil || tok != carryOldToken || src != agentclient.TokenFromStore {
			t.Fatalf("existingCredential = (%q, %q, %v), want (%q, %q, nil)", tok, src, err, carryOldToken, agentclient.TokenFromStore)
		}
	})

	t.Run("case-sensitive store", func(t *testing.T) {
		path, _ := writeCarryFixture(t, upperURL)
		store := newFaultyStore()
		if err := store.Memory.Set(carryKey(upperURL), carryOldToken); err != nil {
			t.Fatal(err)
		}

		s := newCarrySession(path, "10.0.0.5", store, "", false)
		status, detail, err := cliConfigStep(context.Background(), s)
		if err != nil {
			t.Fatalf("cliConfigStep failed: %v", err)
		}
		if status != StatusChanged {
			t.Fatalf("status = %q, want %q", status, StatusChanged)
		}
		if strings.Contains(detail, "; ") {
			t.Fatalf("unexpected note in detail: %q", detail)
		}
		if got := readCarryURL(t, path); got != carryOldURL {
			t.Fatalf("config url = %q, want %q", got, carryOldURL)
		}
		if store.Deletes() != 0 {
			t.Fatalf("store deletes = %d, want 0", store.Deletes())
		}
		if got, err := store.Memory.Get(carryKey(carryOldURL)); err != nil || got != carryOldToken {
			t.Fatalf("new key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
		}
		if got, err := store.Memory.Get(carryKey(upperURL)); err != nil || got != carryOldToken {
			t.Fatalf("old key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
		}
		tok, src, err := s.existingCredential()
		if err != nil || tok != carryOldToken || src != agentclient.TokenFromStore {
			t.Fatalf("existingCredential = (%q, %q, %v), want (%q, %q, nil)", tok, src, err, carryOldToken, agentclient.TokenFromStore)
		}
	})
}

func assertTokenLeftForOtherAgent(t *testing.T, s *Session, path string, store *faultyStore) {
	t.Helper()
	status, detail, err := cliConfigStep(context.Background(), s)
	if err != nil {
		t.Fatalf("cliConfigStep failed: %v", err)
	}
	if status != StatusChanged {
		t.Fatalf("status = %q, want %q", status, StatusChanged)
	}
	if !strings.HasSuffix(detail, carryNoteOtherAgent) {
		t.Fatalf("detail = %q, want suffix %q", detail, carryNoteOtherAgent)
	}
	if strings.Contains(detail, carryOldToken) || strings.Contains(detail, agent.Digest(carryOldToken)) {
		t.Fatalf("detail leaked token or digest: %q", detail)
	}
	if got := readCarryURL(t, path); got != carryNewURL {
		t.Fatalf("config url = %q, want %q", got, carryNewURL)
	}
	if store.Sets() != 0 || store.Deletes() != 0 {
		t.Fatalf("sets=%d deletes=%d, want 0/0", store.Sets(), store.Deletes())
	}
	if got, err := store.Memory.Get(carryKey(carryOldURL)); err != nil || got != carryOldToken {
		t.Fatalf("old key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
	}
	if _, err := store.Memory.Get(carryKey(carryNewURL)); !errors.Is(err, credstore.ErrNotFound) {
		t.Fatalf("new key err = %v, want ErrNotFound", err)
	}
}

func TestCLIConfigDoesNotCarryATokenToAnotherAgent(t *testing.T) {
	otherDigest := agent.Digest("bty.shop.p5.otheragenttoken")

	t.Run("variable empty", func(t *testing.T) {
		path, _ := writeCarryFixture(t, carryOldURL)
		store := newFaultyStore()
		if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
			t.Fatal(err)
		}
		s := newCarrySession(path, carryNewIP, store, "", false)
		s.existing = carryAgentFile(agent.Token{Name: "admin", Scope: "admin", Digest: otherDigest})
		assertTokenLeftForOtherAgent(t, s, path, store)
	})

	t.Run("variable set", func(t *testing.T) {
		path, _ := writeCarryFixture(t, carryOldURL)
		store := newFaultyStore()
		if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
			t.Fatal(err)
		}
		s := newCarrySession(path, carryNewIP, store, carryEnvToken, false)
		s.existing = carryAgentFile(agent.Token{Name: "admin", Scope: "admin", Digest: otherDigest})
		assertTokenLeftForOtherAgent(t, s, path, store)
	})

	t.Run("no existing agent config", func(t *testing.T) {
		path, _ := writeCarryFixture(t, carryOldURL)
		store := newFaultyStore()
		if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
			t.Fatal(err)
		}
		s := newCarrySession(path, carryNewIP, store, "", false)
		s.existing = nil
		assertTokenLeftForOtherAgent(t, s, path, store)
	})

	t.Run("environment absent from agent config", func(t *testing.T) {
		path, _ := writeCarryFixture(t, carryOldURL)
		store := newFaultyStore()
		if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
			t.Fatal(err)
		}
		s := newCarrySession(path, carryNewIP, store, "", false)
		s.existing = &agent.File{
			Environments: []agent.Hosted{{
				Project:     carryProject,
				Environment: "prod",
				Tokens:      []agent.Token{{Name: "admin", Scope: "admin", Digest: agent.Digest(carryOldToken)}},
			}},
		}
		assertTokenLeftForOtherAgent(t, s, path, store)
	})

	t.Run("newly minted token", func(t *testing.T) {
		path, _ := writeCarryFixture(t, carryOldURL)
		store := newFaultyStore()
		if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
			t.Fatal(err)
		}
		s := newCarrySession(path, carryNewIP, store, "", false)
		s.Token = "bty.shop.p5.newlymintedtoken"
		status, detail, err := cliConfigStep(context.Background(), s)
		if err != nil {
			t.Fatalf("cliConfigStep failed: %v", err)
		}
		if status != StatusChanged {
			t.Fatalf("status = %q, want %q", status, StatusChanged)
		}
		if !strings.HasSuffix(detail, carryNoteNewToken) {
			t.Fatalf("detail = %q, want suffix %q", detail, carryNoteNewToken)
		}
		if strings.Contains(detail, carryOldToken) || strings.Contains(detail, agent.Digest(carryOldToken)) {
			t.Fatalf("detail leaked token or digest: %q", detail)
		}
		if got := readCarryURL(t, path); got != carryNewURL {
			t.Fatalf("config url = %q, want %q", got, carryNewURL)
		}
		if store.Sets() != 0 || store.Deletes() != 0 {
			t.Fatalf("sets=%d deletes=%d, want 0/0", store.Sets(), store.Deletes())
		}
		if got, err := store.Memory.Get(carryKey(carryOldURL)); err != nil || got != carryOldToken {
			t.Fatalf("old key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
		}
		if _, err := store.Memory.Get(carryKey(carryNewURL)); !errors.Is(err, credstore.ErrNotFound) {
			t.Fatalf("new key err = %v, want ErrNotFound", err)
		}
	})
}

func TestCLIConfigCarriesATokenTheAgentRecognises(t *testing.T) {
	otherDigest := agent.Digest("bty.shop.p5.otherenvtoken")

	t.Run("matching environment carries", func(t *testing.T) {
		path, _ := writeCarryFixture(t, carryOldURL)
		store := newFaultyStore()
		if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
			t.Fatal(err)
		}
		s := newCarrySession(path, carryNewIP, store, "", false)
		s.existing = &agent.File{
			Environments: []agent.Hosted{
				{
					Project:     carryProject,
					Environment: "other",
					Tokens:      []agent.Token{{Name: "admin", Scope: "admin", Digest: otherDigest}},
				},
				{
					Project:     carryProject,
					Environment: carryEnv,
					Tokens:      []agent.Token{{Name: "admin", Scope: "admin", Digest: agent.Digest(carryOldToken)}},
				},
			},
		}
		status, detail, err := cliConfigStep(context.Background(), s)
		if err != nil {
			t.Fatalf("cliConfigStep failed: %v", err)
		}
		if status != StatusChanged || strings.Contains(detail, "; ") {
			t.Fatalf("cliConfigStep = (%q, %q), want changed without note", status, detail)
		}
		if got := readCarryURL(t, path); got != carryNewURL {
			t.Fatalf("config url = %q, want %q", got, carryNewURL)
		}
		if got, err := store.Memory.Get(carryKey(carryNewURL)); err != nil || got != carryOldToken {
			t.Fatalf("new key = (%q, %v), want (%q, nil)", got, err, carryOldToken)
		}
		if _, err := store.Memory.Get(carryKey(carryOldURL)); !errors.Is(err, credstore.ErrNotFound) {
			t.Fatalf("old key err = %v, want ErrNotFound", err)
		}
	})

	t.Run("digest only in another environment does not carry", func(t *testing.T) {
		path, _ := writeCarryFixture(t, carryOldURL)
		store := newFaultyStore()
		if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
			t.Fatal(err)
		}
		s := newCarrySession(path, carryNewIP, store, "", false)
		s.existing = &agent.File{
			Environments: []agent.Hosted{
				{
					Project:     carryProject,
					Environment: "other",
					Tokens:      []agent.Token{{Name: "admin", Scope: "admin", Digest: agent.Digest(carryOldToken)}},
				},
				{
					Project:     carryProject,
					Environment: carryEnv,
					Tokens:      []agent.Token{{Name: "admin", Scope: "admin", Digest: otherDigest}},
				},
			},
		}
		assertTokenLeftForOtherAgent(t, s, path, store)
	})
}

func TestCLIConfigDoesNotCarryANonAdminToken(t *testing.T) {
	for _, scope := range []string{"read", "deploy"} {
		t.Run(scope, func(t *testing.T) {
			path, _ := writeCarryFixture(t, carryOldURL)
			store := newFaultyStore()
			if err := store.Memory.Set(carryKey(carryOldURL), carryOldToken); err != nil {
				t.Fatal(err)
			}
			s := newCarrySession(path, carryNewIP, store, "", false)
			s.existing = carryAgentFile(agent.Token{
				Name:   scope,
				Scope:  scope,
				Digest: agent.Digest(carryOldToken),
			})
			assertTokenLeftForOtherAgent(t, s, path, store)
		})
	}
}
