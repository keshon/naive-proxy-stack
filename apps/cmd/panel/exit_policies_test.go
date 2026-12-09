package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"naive-proxy-stack/internal/nodepolicy"
)

func TestPanelExitRegistrationAndAutomaticPolicyPublication(t *testing.T) {
	root := t.TempDir()
	state := filepath.Join(root, ".state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(root, "key")
	err = os.WriteFile(key, []byte(hex.EncodeToString(private)), 0600)
	if err != nil {
		t.Fatal(err)
	}
	exits, err := configureExitPolicies(root, key, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	update := func(status string) {
		t.Helper()
		rows := "allowed:u1:secret:" + status + ":2026-12-01:feed-token:direct\n" +
			"other:u2:other-secret:enabled:2026-12-01::direct\n"
		err := nodepolicy.WritePrivate(filepath.Join(state, "users"), []byte(rows))
		if err != nil {
			t.Fatal(err)
		}
	}
	update("enabled")

	const id = "exit-b"
	panel := (&panel{exits: exits}).handler("example.test", "")
	unauthed := httptest.NewRequest(http.MethodPost, "http://example.test/setup/exits/"+id, strings.NewReader(`{"users":["allowed"]}`))
	unauthed.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	panel.ServeHTTP(response, unauthed)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unprotected exit registration: %d", response.Code)
	}
	register := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/setup/exits/"+id, strings.NewReader(`{"users":["allowed"]}`))
		r.SetPathValue("id", id)
		w := httptest.NewRecorder()
		exits.register(w, r)
		return w
	}
	response = register()
	if response.Code != http.StatusCreated {
		t.Fatalf("registration status %d", response.Code)
	}
	var selected struct{ Token string }
	err = json.Unmarshal(response.Body.Bytes(), &selected)
	if err != nil || len(selected.Token) != 64 || register().Code != http.StatusConflict {
		t.Fatal("invalid or repeatable registration")
	}

	relayPort := ""
	fetch := func(token, ack string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "http://example.test/exit-policy/"+id, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set("X-Applied-Policy", ack)
		r.Header.Set("X-Relay-Gateway-Port", relayPort)
		w := httptest.NewRecorder()
		panel.ServeHTTP(w, r)
		return w
	}
	if fetch("wrong", "0").Code != http.StatusForbidden {
		t.Fatal("wrong token fetched policy")
	}
	exit := t.TempDir()
	apply := func(ack string, want uint64) []byte {
		t.Helper()
		w := fetch(selected.Token, ack)
		if w.Code != http.StatusOK {
			t.Fatalf("policy HTTP %d", w.Code)
		}
		snapshot, err := nodepolicy.Apply(exit, id, public, w.Body.Bytes())
		if err != nil || snapshot.Version != want {
			t.Fatalf("apply: version %d, error %v", snapshot.Version, err)
		}
		return w.Body.Bytes()
	}
	first := apply("0", 1)
	if !bytes.Equal(first, apply("1", 1)) {
		t.Fatal("unchanged credentials created a new policy")
	}
	update("disabled")
	apply("1", 2)
	apply("2", 2)
	registry, err := os.ReadFile(filepath.Join(exit, "users"))
	if err != nil || !bytes.Contains(registry, []byte(":disabled:")) ||
		bytes.Contains(registry, []byte("other-secret")) || bytes.Contains(registry, []byte("feed-token")) {
		t.Fatal("wrong exit registry")
	}
	record, err := exits.load(id)
	if err != nil || record.Applied != 2 || record.TokenHash == selected.Token {
		t.Fatal("wrong persisted registration state")
	}
	relayPort = "17442"
	apply("2", 3)
	record, err = exits.load(id)
	if err != nil || record.RelayPort != 17442 || record.RelayVersion != 3 || record.Applied != 2 {
		t.Fatal("relay capability must wait for the signed policy acknowledgement")
	}
	apply("3", 3)
	snapshot, err := nodepolicy.Installed(exit)
	if err != nil || len(snapshot.RelayControl) != 64 || snapshot.RelayControl != record.RelayControl {
		t.Fatal("exit did not install its private relay control token")
	}
}
