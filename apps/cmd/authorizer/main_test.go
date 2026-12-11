package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"naive-proxy-stack/internal/enrollment"
	"naive-proxy-stack/internal/nodepolicy"
)

func TestRelayReadinessRequiresInstalledPolicy(t *testing.T) {
	const route = "via-relay"
	peers := enrollment.Store(t.TempDir())
	err := peers.Register(route, []byte("fixture"))
	if err != nil {
		t.Fatal(err)
	}
	address := enrollment.Address(route)
	peer, err := peers.Lookup(address)
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	a := authorizer{exitPolicy: state, peers: peers}
	request := httptest.NewRequest(http.MethodGet, "/relay-ready", nil)
	request.Header.Set("X-Naive-Ingress", "enrolled:"+address.String())
	request.Header.Set("X-Naive-Probe-Key", peer.Key)
	check := func(want string) {
		t.Helper()
		result := httptest.NewRecorder()
		a.relayReady(result, request)
		if result.Code != http.StatusNoContent || result.Header().Get("X-Naive-Policy-Ready") != want {
			t.Fatalf("readiness before/after policy: status=%d, header=%q", result.Code, result.Header().Get("X-Naive-Policy-Ready"))
		}
	}
	check("")
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := nodepolicy.Snapshot{Node: "exit-b", RelayRoutes: []string{route}}
	signed, _, err := nodepolicy.UpdateSnapshot(filepath.Join(state, "candidate"), snapshot, private)
	if err != nil {
		t.Fatal(err)
	}
	_, err = nodepolicy.Apply(state, snapshot.Node, public, signed)
	if err != nil {
		t.Fatal(err)
	}
	check("true")
}

func TestAuthorizationReadsPublishedRegistry(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users")
	a := authorizer{registry: path}
	publish := func(rows string) {
		t.Helper()
		candidate := filepath.Join(dir, "candidate")
		err := os.WriteFile(candidate, []byte(rows), 0o600)
		if err != nil {
			t.Fatal(err)
		}
		err = os.Rename(candidate, path)
		if err != nil {
			t.Fatal(err)
		}
	}
	check := func(login, password string, want int) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/authorize", nil)
		request.SetBasicAuth(login, password)
		response := httptest.NewRecorder()
		a.ServeHTTP(response, request)
		if response.Code != want {
			t.Fatalf("authorization for %q returned %d, want %d", login, response.Code, want)
		}
	}

	oldLogin, newLogin := "u"+strings.Repeat("a", 16), "u"+strings.Repeat("b", 16)
	oldPassword, newPassword := strings.Repeat("a", 64), strings.Repeat("b", 64)
	legacy := "legacy:" + oldLogin + ":" + oldPassword
	active := "active:" + newLogin + ":" + newPassword + ":enabled:\n"
	checkHealth := func(want int) {
		t.Helper()
		request := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		response := httptest.NewRecorder()
		a.health(response, request)
		if response.Code != want {
			t.Fatalf("registry health returned %d, want %d", response.Code, want)
		}
	}
	check(oldLogin, oldPassword, http.StatusServiceUnavailable)
	publish("")
	checkHealth(http.StatusServiceUnavailable)
	publish(legacy + ":disabled:\n")
	checkHealth(http.StatusServiceUnavailable)
	publish(legacy + "\n" + active)
	checkHealth(http.StatusNoContent)
	check(oldLogin, oldPassword, http.StatusNoContent)
	check(newLogin, newPassword, http.StatusNoContent)
	check(newLogin, "wrong", http.StatusForbidden)

	publish(legacy + ":disabled:\n" + active)
	check(oldLogin, oldPassword, http.StatusForbidden)
	check(newLogin, newPassword, http.StatusNoContent)
	publish(active + "invalid row\n")
	checkHealth(http.StatusServiceUnavailable)
	check(newLogin, newPassword, http.StatusServiceUnavailable)
}
