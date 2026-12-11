package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"naive-proxy-stack/internal/exit"

	"naive-proxy-stack/internal/nodepolicy"
)

func TestPolicySyncRetainsLastAppliedRegistry(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const node = "exit-b"
	const token = "test-dedicated-token-for-one-exit"
	dir := t.TempDir()
	path := filepath.Join(t.TempDir(), "policy.json")
	publish := func(version uint64, registry string) {
		t.Helper()
		data, err := nodepolicy.Sign(node, version, []byte(registry), private)
		if err != nil {
			t.Fatal(err)
		}
		err = nodepolicy.WritePrivate(path, data)
		if err != nil {
			t.Fatal(err)
		}
	}
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(dir, "users"))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	server := httptest.NewTLSServer(policyHandler(path, token))
	defer server.Close()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	publish(1, "lab:user:password:enabled:2026-12-01:feed-secret:direct\n")
	source := nodepolicy.Source{URL: endpoint, Token: token, Dir: dir, Node: node, Key: public}
	snapshot, err := source.Fetch(ctx, server.Client(), 0)
	if err != nil || snapshot.Version != 1 || strings.Contains(read(), "feed-secret") {
		t.Fatalf("initial policy: version %d, error %v", snapshot.Version, err)
	}

	publish(2, "lab:user:password:disabled:2026-12-01:feed-secret:direct\n")
	snapshot, err = source.Fetch(ctx, server.Client(), 1)
	if err != nil || snapshot.Version != 2 || !strings.Contains(read(), ":disabled:") {
		t.Fatalf("revoked policy: version %d, error %v", snapshot.Version, err)
	}
	publish(1, "lab:user:password:enabled:2026-12-01::direct\n")
	_, err = source.Fetch(ctx, server.Client(), 2)
	if err == nil || !strings.Contains(read(), ":disabled:") {
		t.Fatal("older policy reopened access")
	}
	source.Token = "wrong-token"
	_, err = source.Fetch(ctx, server.Client(), 2)
	if err == nil || !strings.Contains(read(), ":disabled:") {
		t.Fatal("unauthorized policy request changed the registry")
	}
	err = os.Remove(filepath.Join(dir, "users"))
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err = nodepolicy.Restore(dir, node, public)
	if err != nil || snapshot.Version != 2 || !strings.Contains(read(), ":disabled:") {
		t.Fatalf("failed to restore policy without master: %d %v", snapshot.Version, err)
	}
}

type testAdapter func(context.Context, map[string]string) error

func (apply testAdapter) Apply(ctx context.Context, users map[string]string) error {
	return apply(ctx, users)
}

func TestPolicyAckWaitsForEveryEngine(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := nodepolicy.Sign("exit-b", 3, []byte("name:login:password:enabled:2026-12-01::direct\n"), private)
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	defer stop()
	acks := make(chan string, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case acks <- r.Header.Get("X-Applied-Policy"):
		case <-ctx.Done():
			return
		}
		_, err := w.Write(signed)
		if err != nil {
			t.Errorf("write signed policy: %v", err)
		}
	}))
	defer server.Close()
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}

	var ready atomic.Bool
	protocols := []exit.Protocol{
		{Name: "first", Adapter: testAdapter(func(_ context.Context, users map[string]string) error {
			if users["login"] != "password" {
				return errors.New("missing allowed user")
			}
			return nil
		})},
		{Name: "second", Adapter: testAdapter(func(_ context.Context, _ map[string]string) error {
			if !ready.Load() {
				return errors.New("engine unavailable")
			}
			return nil
		})},
	}
	source := nodepolicy.Source{URL: endpoint, Token: "test-token", Dir: t.TempDir(), Node: "exit-b", Key: public}
	done := make(chan struct{})
	go func() {
		defer close(done)
		syncPolicies(ctx, 10*time.Millisecond, source, "direct", protocols)
	}()
	defer func() {
		stop()
		<-done
	}()
	for range 2 {
		select {
		case ack := <-acks:
			if ack != "0" {
				t.Fatalf("premature acknowledgement %q", ack)
			}
		case <-ctx.Done():
			t.Fatal("expected a poll before every engine was ready")
		}
	}
	ready.Store(true)
	for {
		select {
		case ack := <-acks:
			if ack == "3" {
				return
			}
		case <-ctx.Done():
			t.Fatal("expected acknowledgement after the engine recovered")
		}
	}
}

type observedLocalUsers chan map[string]string

func (o observedLocalUsers) Apply(ctx context.Context, users map[string]string) error {
	select {
	case o <- users:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func TestLocalExitTracksDirectAccessWithoutRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "users")
	write := func(registry string) {
		t.Helper()
		if err := nodepolicy.WritePrivate(path, []byte(registry)); err != nil {
			t.Fatal(err)
		}
	}
	write("direct:u1111111111111111:one:enabled:::direct\nrelay:u2222222222222222:two:enabled:::relay\n")
	ctx, cancel := context.WithCancel(t.Context())
	seen := make(observedLocalUsers)
	done := make(chan struct{})
	go func() {
		defer close(done)
		syncLocalUsers(ctx, time.Millisecond, path, "direct", []exit.Protocol{{Name: "fixture", Adapter: seen}})
	}()
	defer func() {
		cancel()
		<-done
	}()
	tick := time.NewTimer(3 * time.Second)
	defer tick.Stop()
	select {
	case users := <-seen:
		if len(users) != 1 || users["u1111111111111111"] != "one" {
			t.Fatal("local exit did not honor direct route access")
		}
	case <-tick.C:
		t.Fatal("local registry was not applied")
	}
	write("direct:u1111111111111111:one:disabled:::direct\nrelay:u2222222222222222:two:enabled:::relay\n")
	for {
		select {
		case users := <-seen:
			if len(users) == 0 {
				return
			}
		case <-tick.C:
			t.Fatal("local exit did not revoke the user")
		}
	}
}

func TestRelayRouteGrantIsolatesAndRevokesEngineAccounts(t *testing.T) {
	engines := []string{"trojan", "anytls", "hysteria2"}
	registry := "local:u1111111111111111:one:enabled:::direct\n" +
		"relay:u2222222222222222:two:enabled:::via-a\n" +
		"other:u3333333333333333:three:enabled:::via-b\n"
	channels := make([]observedLocalUsers, 0, len(engines))
	protocols := make([]exit.Protocol, 0, len(engines))
	for _, engine := range engines {
		seen := make(observedLocalUsers, 1)
		channels = append(channels, seen)
		protocols = append(protocols, exit.Protocol{Name: engine, Adapter: seen})
	}
	apply := func(registry string, count int) {
		t.Helper()
		if err := exit.ApplyRoute(t.Context(), nodepolicy.Snapshot{Registry: registry}, "via-a", protocols); err != nil {
			t.Fatal(err)
		}
		for i, seen := range channels {
			users := <-seen
			if len(users) != count || count > 0 && users["u2222222222222222"] != "two" {
				t.Fatalf("%s received the wrong access grants", engines[i])
			}
		}
	}
	apply(registry, 1)
	apply(strings.Replace(registry, "two:enabled:::via-a", "two:enabled:::via-b", 1), 0)
}

func TestRouteEnginesFollowInstalledPolicy(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "node-policy.json")
	policy := nodepolicy.Snapshot{
		Node:        "exit-b",
		Registry:    "relay:relay-user:one:enabled:::via-a\nother:direct-user:two:enabled:::direct\n",
		RelayRoutes: []string{"via-a"},
	}
	install := func(snapshot nodepolicy.Snapshot) {
		t.Helper()
		_, _, err := nodepolicy.UpdateSnapshot(path, snapshot, private)
		if err != nil {
			t.Fatal(err)
		}
	}
	install(policy)

	ctx, stop := context.WithTimeout(t.Context(), 5*time.Second)
	seen := make(observedLocalUsers, 1)
	source := nodepolicy.Source{Dir: dir, Node: policy.Node, Key: public}
	protocols := []exit.Protocol{{Name: "trojan", Adapter: seen}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		syncRouteEngines(ctx, 10*time.Millisecond, source, "via-a", protocols)
	}()
	defer func() {
		stop()
		<-done
	}()

	select {
	case users := <-seen:
		if len(users) != 1 || users["relay-user"] != "one" {
			t.Fatal("route engines received the wrong access grants")
		}
	case <-ctx.Done():
		t.Fatal("route engines did not read the installed policy")
	}
	policy.RelayRoutes = nil
	install(policy)
	for {
		select {
		case users := <-seen:
			if len(users) != 0 {
				continue
			}
			_, err = os.Stat(filepath.Join(dir, "users"))
			if !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("route engines wrote to the policy volume: %v", err)
			}
			return
		case <-ctx.Done():
			t.Fatal("removing the route did not revoke engine access")
		}
	}
}
