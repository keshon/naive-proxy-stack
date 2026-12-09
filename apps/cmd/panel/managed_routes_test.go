package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestManagedExitUsesItsRouteGrant(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "users")
	routes := "# exit-route other-exit remote exit.example.com u1111111111111111,u2222222222222222,u3333333333333333\n"
	err := os.WriteFile(filepath.Join(dir, "routes.conf"), []byte(routes), 0600)
	if err != nil {
		t.Fatal(err)
	}
	registry := "allowed:u1111111111111111:secret-one:enabled:::other-exit\n" +
		"local:u2222222222222222:secret-two:enabled:::direct\n" +
		"all:u3333333333333333:secret-three:enabled::\n" +
		"unregistered:u4444444444444444:secret-four:enabled::\n"
	filtered, err := exitRouteRegistry(path, "remote", registry)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(filtered, "allowed:u1111111111111111:secret-one:enabled:::direct") ||
		!strings.Contains(filtered, "all:u3333333333333333:") ||
		strings.Contains(filtered, "secret-two") || strings.Contains(filtered, "secret-four") {
		t.Fatal("external exit did not enforce its own grant")
	}

	legacy, err := exitRouteRegistry(path, "before-routes", registry)
	if err != nil || legacy != registry {
		t.Fatal("unattached node policy changed")
	}
}
